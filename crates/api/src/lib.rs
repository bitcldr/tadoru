//! The management API: HTTP over a Unix domain socket.
//!
//! Every read answers from the published snapshot, which is what the server is
//! running. Every change becomes a command and goes through
//! the one write path. No handler writes a file of the config root, which
//! keeps the single-writer rule true. The handlers of accounts and setup write
//! their own rows of the accounts and the setup token file.
//!
//! The default listener is a socket in the runtime directory, not a port. That
//! makes the default reachable by a local administrator and by nothing on the
//! network, which is the right default for an interface that can change what a
//! network resolves.

// A `Problem` is a response body, not an error carried up a stack: a function
// returns one, its caller writes it out, and nothing propagates. So the size the
// lint is about is paid once on a request that is already refused. Boxing it, or
// splitting the fields RFC 9457 asks for into a second heap allocation, would buy
// nothing and make the type that describes the wire format harder to read.
#![allow(clippy::result_large_err)]

mod acts;
pub mod alt_svc;
pub mod audit;
pub mod auth;
pub mod blocking_refresh;
pub mod cache;
pub mod catalog;
mod changes_running;
#[cfg(any(feature = "console", test))]
pub mod console;
pub mod debug_report;
pub mod difference;
pub mod dns_client;
pub mod dry_run;
mod entity_tag;
pub mod expiry;
pub mod forwarder_catalog;
pub mod guard;
mod http3;
pub mod info;
pub mod list_import;
pub mod list_upload;
pub mod listener_device_health;
pub mod logs;
pub mod node_pkcs12;
pub mod node_secrets;
mod pin_shape;
pub mod problem;
pub mod proof_header;
pub mod quic;
pub mod reference;
pub mod routes;
pub mod search;
mod secret_decode;
pub mod secrets;
pub mod setting_rules;
mod settings_file;
pub mod setup;
pub mod sign_in;
pub mod signing_health;
pub mod signing_override;
pub mod tcp;
pub mod telemetry;
pub mod telemetry_health;
pub mod tls;
pub mod transfer_identity;
pub mod tsig_keys;
mod unsigned;
pub mod upstreams;
mod waits;
pub mod zone_catalog;
pub mod zone_changes;
pub mod zone_checkpoint;
pub mod zone_clock_resume;
pub mod zone_consumer;
pub mod zone_convert;
pub mod zone_freeze;
pub mod zone_import;
pub mod zone_kind;
pub mod zone_local_root;
pub mod zone_records;
pub mod zone_refresh;
pub mod zone_secondary;
pub mod zone_signing;
pub mod zone_update;
pub mod zones;

#[cfg(all(test, unix))]
mod socket_browser_tests;

use std::sync::Arc;

use axum::Router;
use config::ConfigManager;
use settings::Live;

pub use guard::{Door, FromDoor};
pub use problem::Problem;
pub use waits::Waits;
pub use zone_consumer::CatalogEnds;
pub use zone_local_root::{LocalRootLook, LocalRootReason, LocalRootSeen, OutOfUse, SlotWithdrawn};
pub use zone_refresh::StubRefresh;
pub use zone_secondary::CopyRefresh;

/// Everything a handler needs. Cheap to clone: four pointers.
#[derive(Clone)]
pub struct ApiState {
    /// The one writer. Handlers submit commands to it and never write anything
    /// themselves.
    pub config: Arc<ConfigManager>,
    /// What the server is running, which is what a read answers from.
    pub live: Arc<Live>,
    /// What proves a caller: password verifiers, tokens and sessions.
    /// The roles are in the snapshot, because they are
    /// configuration; only what proves an identity is here.
    pub auth: Arc<state::AuthStore>,
    /// The key that opens the seeds of the second factors, as the server holds it at each ask. `None` where the state
    /// is built by hand, and then no code of a phone is right.
    pub seal_key: Option<SealKeyNow>,
    /// Failed attempts, counted so that guessing a token is slow.
    pub attempts: Arc<auth::Attempts>,
    /// The places of the reads of `auth` and the budget of one request (`auth::Reads`). Every read
    /// of the store by a handler goes through `auth::read`, on a blocking thread.
    pub auth_reads: Arc<auth::Reads>,
    /// The times of one request. The server passes [`Waits::SERVER`].
    pub waits: Waits,
    /// How many changes may be waiting for the write path at once.
    ///
    /// Every change queues a blocking task that waits for the one write lock. A
    /// client that gives up leaves its task queued, so without a bound a caller can
    /// fill the blocking pool and hold up the watcher and the shutdown with it. Found
    /// by review.
    pub writing: Arc<tokio::sync::Semaphore>,
    /// How many checks may hold a place of [`ApiState::writing`] at once: [`CHECKING_AT_ONCE`].
    ///
    /// A check takes one of these first, then its place among the changes that wait, and holds
    /// both until it ends. So the checks never hold more than half of the places, and the saves
    /// keep the rest.
    pub checking: Arc<tokio::sync::Semaphore>,
    /// How many looks for the trace of a journal may run at once: [`LOOKING_AT_ONCE`]. Each one
    /// reads the ledger and the state root on a blocking thread, and holds its place until it ends,
    /// past the time of its read too, so many reads of zones cannot fill the threads of blocking
    /// work.
    pub looking: Arc<tokio::sync::Semaphore>,
    /// How many reads of the signing of a zone may run at once: [`SIGNING_READS_AT_ONCE`]. Each one
    /// waits for the lock of the write path on a blocking thread, past the time of its request too.
    pub signing_reads: Arc<tokio::sync::Semaphore>,
    /// How many passwords may be hashed at once.
    ///
    /// argon2id asks for 19 MiB and about 100 milliseconds each time, on purpose.
    /// Without a limit, a caller who can start any number of logins at once takes
    /// the machine's memory rather than guessing a password. Found by review.
    pub hashing: Arc<tokio::sync::Semaphore>,
    /// How many comparisons of two revisions may read at once, `difference::COMPARING_AT_ONCE`.
    /// Each holds the texts of one file at a time.
    pub comparing: Arc<tokio::sync::Semaphore>,
    /// The places for the pages of the history that are narrowed to what an account can view, as many as
    /// for the comparisons.
    pub narrowing: Arc<tokio::sync::Semaphore>,
    /// How many reads of the query log that its indexes do not answer alone may run at once:
    /// [`SCANNING_AT_ONCE`]. `query_log::Filter::scans` names them. Each one can read every
    /// row of the bound of a page. One that gets no place within [`SCANNING_WAIT`] is refused
    /// with 429 `busy` rather than slowing the others.
    pub scanning: Arc<tokio::sync::Semaphore>,
    /// The two budgets of request bodies in flight (`guard::Budgets`).
    pub bodies: Arc<guard::Budgets>,
    /// The store of the query log, when there is one. `None` is a build with no query log, such
    /// as a test. A log that still starts, or that is off, is `Some`, and the endpoints that read
    /// it answer 503 `query-log-starting` or `unavailable` rather than failing as though the
    /// server were broken. A redaction goes through its flow too, whose writer is the one writer
    /// of the log.
    pub queries: Option<query_log::LogStore>,
    /// The start of the query log of a test, whose drop stops the log: held as long as the state
    /// of the routes lives.
    #[cfg(test)]
    pub(crate) _log_hold: Option<testing::LogHold>,
    /// The handle of the query path of that log, which a test feeds rows through.
    #[cfg(test)]
    pub(crate) query_log: Option<query_log::QueryLog>,
    /// What the blocking half of the server is serving, for the health line.
    ///
    /// `None` where nothing keeps the lists current, which is a build of the API without the
    /// refresh task behind it: the tests here, and any future caller that mounts the router on its
    /// own. The health line then says nothing about blocking rather than saying it is broken.
    pub blocking: Option<Blocking>,
    /// Whether blocking is on, read and written over `/api/blocking/state`.
    ///
    /// Not inside `Blocking` above: that struct is about the refresh task and is absent from a
    /// build with no task behind it, and the switch exists whether or not anything is keeping a
    /// list current. `pipeline` holds the other end of the same pointer.
    pub switch: Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
    /// The channel to the task that browses and flushes the cache.
    ///
    /// `None` where nothing answers it, which is a build of the API without the query path behind
    /// it: the tests here, and any caller that mounts the router on its own. Both routes then
    /// answer 503, the same as a report about blocking with no refresh task behind it.
    pub cache: Option<cache::CacheControl>,
    /// The channel to the task that reads how each upstream did. `None` where nothing answers it,
    /// and the route then answers 503.
    pub upstreams: Option<upstreams::UpstreamsControl>,
    /// The channel to the task that answers the blocking search.
    /// `None` where nothing answers it, and the
    /// route then answers 503 `search-unavailable`.
    pub search: Option<search::SearchControl>,
    /// The channel to the task of the binary that asks a server for the DNS client, with the one
    /// permit and the one window of the server. `None`
    /// where nothing answers it.
    pub dns_client: Option<dns_client::DnsClientControl>,
    /// Which routes answer without the DNSSEC signatures, from the probe of the last reload.
    /// `None` where nothing probes at all, which is
    /// every test that builds this state by hand.
    pub signatures: Option<Arc<tadoru_core::Signatures>>,
    /// How far the wall clock is trusted, for the `clock` object of the health report.
    /// The report reads atomics and no file, so
    /// the object adds no file read to a route that needs no credential. `None` where the state is
    /// built by hand.
    pub clock: Option<Arc<tadoru_core::ClockGate>>,
    /// The zone clock of this run, which the resume route reaches. `None` where
    /// the state is built by hand, and the route then answers `clock-off`.
    pub zone_clock: Option<Arc<zone_store::zone_clock::SharedClock>>,
    /// What the scheduler of the expiry sweep last knew of each zone, which it publishes after
    /// each look and each sweep, for `expiry` of `GET /api/zones/{id}` and of the health report.
    /// `None` where the state is built by hand: a group past its time then reads as
    /// held by the clock.
    pub expiry: Option<Published<tadoru_core::ExpiryReport>>,
    /// What the task that renews the signatures last knew of each signed zone, for the health report
    /// and for `GET /api/zones/{id}/signing`. `None` where the state is built by hand, and then both
    /// say nothing of a renewal.
    pub signing: Option<Published<tadoru_core::SigningReport>>,
    /// What the last look at the servers of each signed zone saw, for
    /// `GET /api/zones/{id}/signing`. `None` where the state is built by hand, and then the route
    /// names no server.
    pub signing_looks: Option<Published<tadoru_core::SigningLooks>>,
    /// The negative trust anchors that a probe lifted, which the NTA task publishes. Empty where
    /// nothing probes, and then an entry reads as `active` or `waiting` on its clock.
    pub lifted: Arc<arc_swap::ArcSwap<std::collections::HashSet<tadoru_core::NegativeAnchor>>>,
    /// What the anchor task last knew about the root keys, which it publishes after each refresh.
    /// `None` where the state is built by hand, and then the `anchors` object is absent.
    pub anchors: Option<Arc<arc_swap::ArcSwap<tadoru_core::AnchorReport>>>,
    /// What the listener set knows about each certificate of the TLS listeners, which it writes at
    /// each revision and each hourly read. `None` where the
    /// state is built by hand, and then the `certificates` list is absent.
    pub certificates: Option<Arc<arc_swap::ArcSwap<Vec<tadoru_core::CertificateReport>>>>,
    /// What the last commit knows about discovery: the encrypted endpoints this node names at
    /// `_dns.resolver.arpa`, and why it names none where it does not.
    /// `None` where the state
    /// is built by hand, and then the `discovery` object is absent.
    pub discovery: Option<Arc<arc_swap::ArcSwap<tadoru_core::DiscoveryReport>>>,
    /// Each secret of the node, then each one that all nodes share, that is unreadable, which the
    /// secret task of the binary publishes at the start and after each change. `None` where the
    /// state is built by hand, and then the `secrets` list is absent.
    pub secrets: Option<Published<Vec<tadoru_core::SecretProblem>>>,
    /// Why the key file of TSIG does not read, which the secret task of the binary publishes at
    /// the start and after each change, and `None` inside where it reads or is absent. `None`
    /// where the state is built by hand, and then the `tsig_keys` object is absent.
    pub tsig_keys: Option<Published<Option<tadoru_core::TsigFileFault>>>,
    /// Why no login over the sign-in provider can start now, for the health. `None` where the
    /// state is built by hand, and then the `sign_in` object is absent.
    pub sign_in: Option<SignInNow>,
    /// Each served listener whose sockets do not all hold the device of the name of their entry,
    /// which the binary publishes after each pass of its watch of the devices and each commit.
    /// `None` where the state is built
    /// by hand, and then the health names no such listener.
    pub listener_devices: Option<Published<Vec<tadoru_core::DeviceFault>>>,
    /// The channel to the task of the binary that hands the changes of a secret of the node, or of
    /// one that all nodes share, to the secret task, the one writer of both.
    /// `None` where nothing answers it, and the routes of the secrets then answer 503.
    pub node_secrets: Option<node_secrets::SecretControl>,
    /// The door of the client identity of transfers, over the one handle of the process. `None`
    /// where nothing answers it, and its route then answers 503.
    pub transfer_identity: Option<transfer_identity::IdentityControl>,
    /// The channel to the task of the binary that hands the changes of the TSIG keys to the secret
    /// task, the one writer of `secrets/tsig/`. `None` where nothing answers it, and the three
    /// routes of the keys then answer 503.
    pub tsig_control: Option<tsig_keys::TsigControl>,
    /// The stub routes that the query path has in force, which it publishes with each policy that
    /// it puts in force, for `GET /api/zones/{id}`. So
    /// the route shows the servers that the walk starts at, of the revision it names. Empty where
    /// nothing publishes, as in a state built by hand.
    pub stubs_in_force: Published<zone::StubsInForce>,
    /// Where each ANAME owner stands, which the flattening task of the binary publishes at each
    /// revision it follows and every ten seconds, for `GET /api/zones/{id}`.
    /// Empty where nothing flattens, as in a state built
    /// by hand.
    pub anames: Published<tadoru_core::AnameReport>,
    /// The asks to the refresh task of the stub zones that learn their servers, and the report of
    /// their tries, for `POST /api/zones/{id}/refresh` and `GET /api/zones/{id}`. `None` where
    /// nothing refreshes, as in a state built by hand: the refresh then answers 503, and the read
    /// shows no try.
    pub stub_refresh: Option<StubRefresh>,
    /// The report of the tries of the refresh task of the secondary zones, for `GET
    /// /api/zones/{id}`. `None` where nothing refreshes a secondary, as in a state built by hand:
    /// the read then names the state of each secondary `pending`, and shows no try.
    pub secondary_refresh: Option<CopyRefresh>,
    /// What the binary knows about itself, for `GET /api/info`.
    /// `None` where the state is built by hand, and then
    /// the route answers 503.
    pub info: Option<Arc<info::Process>>,
    /// What the process serves that only a restart moves, which the binary writes at the start
    /// and after each commit. `Applied` and `GET /api/info`
    /// read it for `waits_for_restart`. `None` where the state is built by hand, and then the list
    /// is empty.
    pub serving: Option<Arc<arc_swap::ArcSwap<tadoru_core::Serving>>>,
    /// The ring of recent lines of the log that `GET /api/logs` reads, with the permits of its
    /// reads. `None` where the state is built by hand, and then the route answers 503.
    pub logs: Option<logs::Served>,
    /// What `GET /api/debug-report` reads beside the other parts of the state, with the permit of its
    /// reads. `None` where the state is built by hand, and then the route answers 503.
    pub debug_report: Option<debug_report::Served>,
}

/// The ask for the key that opens the seeds of the second factors. A key that the server makes later comes with the
/// next ask. It opens seeds and seals none.
#[derive(Clone)]
pub struct SealKeyNow(Arc<dyn Fn() -> Option<Arc<state::SealKey>> + Send + Sync>);

impl SealKeyNow {
    pub fn new(ask: impl Fn() -> Option<Arc<state::SealKey>> + Send + Sync + 'static) -> Self {
        Self(Arc::new(ask))
    }

    fn get(&self) -> Option<Arc<state::SealKey>> {
        (self.0)()
    }
}

/// The ask for why no login over the sign-in provider can start now, with the settings and the
/// secret of now.
#[derive(Clone)]
pub struct SignInNow(Arc<dyn Fn() -> Option<tadoru_core::SignInWithheld> + Send + Sync>);

impl SignInNow {
    pub fn new(
        ask: impl Fn() -> Option<tadoru_core::SignInWithheld> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(ask))
    }

    fn get(&self) -> Option<tadoru_core::SignInWithheld> {
        (self.0)()
    }
}

/// A value that a task beside the API publishes, which a route reads and never writes.
///
/// One pointer, whose other end the writer holds. The handle gives `load` alone, so no route can
/// put a value in place of what the writer published. Review found the API holding the
/// writable map that the query path routes from.
#[derive(Debug)]
pub struct Published<T>(Arc<arc_swap::ArcSwap<T>>);

impl<T> Published<T> {
    /// A handle that reads what is published at `pointer`.
    pub fn new(pointer: Arc<arc_swap::ArcSwap<T>>) -> Self {
        Self(pointer)
    }

    /// The value published last.
    pub fn load(&self) -> arc_swap::Guard<Arc<T>> {
        self.0.load()
    }
}

impl<T> Clone for Published<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: Default> Default for Published<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

/// The two things a report about blocking reads, both without a lock.
///
/// The compiled sets and the record of what each pass did. Both are published by the refresh task
/// with one pointer swap, so a handler reads them without waiting for anything and without touching
/// a file: `/api/health` needs no credentials, and a file read per request on that endpoint is a
/// lever anybody can pull.
#[derive(Clone)]
pub struct Blocking {
    /// The compiled set of every source that is serving one.
    pub held: Arc<arc_swap::ArcSwap<blocklist::Sources>>,
    /// What the last pass over each source did.
    pub records: Arc<arc_swap::ArcSwap<blocklist::record::Records>>,
    /// Whether the task that keeps them current is still running.
    ///
    /// It is set false where that task ends, which is a panic inside it. Without it, a report of
    /// numbers nobody is keeping current reads exactly like a report of numbers somebody is. Found
    /// by review.
    pub refreshing: Arc<std::sync::atomic::AtomicBool>,
    /// One pass over one source, for a refresh somebody asks for.
    ///
    /// The same handle the refresh task uses, so a refresh over the API and a refresh on the timer
    /// are the same pass with the same publishing rules.
    pub refresher: Option<Arc<blocklist_sources::Refresher>>,
}

impl Blocking {
    /// Whether anything is keeping the lists current.
    #[must_use]
    pub fn refreshing(&self) -> bool {
        self.refreshing.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// When the timer reads each source next, as the refresh task last set it. Empty where no
    /// refresher is wired, so no row gives a time that nothing keeps.
    #[must_use]
    pub fn next_reads(&self) -> Arc<blocklist_sources::NextReads> {
        self.refresher
            .as_ref()
            .map_or_else(Arc::default, |refresher| refresher.next_reads())
    }
}

/// The whole API, mounted under `/api`, for the requests of one door.
///
/// The outermost layer inserts `door` into every request, so no request reaches a handler without
/// the door that it came through.
pub fn router(state: ApiState, door: Door) -> Router {
    let whole = state.waits.request();
    Router::new()
        .nest("/api", routes::router_of(door))
        // The choke point of the refusals of a settings body, inside the guard of the body, which
        // holds the bytes whole: where they name a setting of transfers over TLS, every refusal of
        // the request has fixed words, and so has each refusal that it records.
        .route_layer(axum::middleware::from_fn(pin_shape::withhold))
        // The limits of a body, inside the guard of the role, so a protected request takes bytes
        // from its budget only after its role is proved.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            guard::body,
        ))
        // The guard of the role, on every route and on no fallback, so it runs after a route
        // matched and before the extractors of its handler read the path or the body.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            guard::role,
        ))
        // The address of each request of a door of the network, over TCP or HTTP/3, outside the
        // guard, which counts failed attempts under it. The socket passes.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            guard::remote,
        ))
        // A path nobody serves and a method a path does not take both answer with a
        // problem document, like every other failure here. Without this they answered
        // with an empty body and a bare status, so a client with one way of reading a
        // failure had two. Found by review.
        .fallback(unknown)
        .method_not_allowed_fallback(wrong_method)
        .with_state(state)
        // `guard::body` bounds every body by the limit of its route, and answers past it with a
        // problem document. This is what the `Bytes` extractors read, and axum's own default for
        // it is 2 MiB, so without this line a zone of 8 MiB that the guard let through would be
        // refused by the extractor. The import of a zone sets its own, `IMPORT_BODY`, on its
        // route. The layer of tower-http that once refused a long
        // `content-length` here answered with bare text, and before the guard. Found by review.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn(timeout))
        // The bound of each request starts where the service is called, as the timer of the layer
        // of tower-http did, so each route keeps its whole budget.
        .layer(tower::util::MapRequestLayer::new(
            move |request: axum::extract::Request| bounded(request, whole),
        ))
        .layer(axum::Extension(door))
        // The counts of a TCP door, which a problem names and the door labels.
        .layer(axum::middleware::map_response(
            move |answer: axum::response::Response| async move {
                telemetry::answered(door, &answer);
                answer
            },
        ))
        // Outermost, so every answer gets them: the 503 of the timeout and the fallbacks too.
        .layer(axum::middleware::map_response(answer_headers))
}

/// The bound of one request, which [`bounded`] puts in the extensions of each request where the service is called: when it
/// ends, and the answer that a route asks for in place of the bare 503, once the route started
/// work whose outcome its client must learn.
#[derive(Clone)]
pub(crate) struct RequestBound {
    until: tokio::time::Instant,
    late: Arc<std::sync::OnceLock<fn() -> axum::response::Response>>,
}

impl RequestBound {
    /// A bound of `whole` that starts now.
    fn starting_now(whole: std::time::Duration) -> Self {
        Self {
            until: tokio::time::Instant::now() + whole,
            late: Arc::default(),
        }
    }

    /// When the bound ends, by the clock of the runtime.
    pub(crate) fn until(&self) -> tokio::time::Instant {
        self.until
    }

    /// Whether the bound ended, by the clock of the runtime. A route checks it before it starts
    /// work that the bound cannot stop, because a stall of the runtime can bring a request to the
    /// route past its bound before the timer of the bound fired.
    pub(crate) fn passed(&self) -> bool {
        tokio::time::Instant::now() >= self.until
    }

    /// Answer `late()` in place of the bare 503 where the bound ends, for a route that starts work
    /// now that goes on past its request. The first call holds.
    pub(crate) fn answer_late_with(&self, late: fn() -> axum::response::Response) {
        let _ = self.late.set(late);
    }
}

/// Put the bound of `request` in its extensions, `whole` from now.
fn bounded(
    mut request: axum::extract::Request,
    whole: std::time::Duration,
) -> axum::extract::Request {
    request
        .extensions_mut()
        .insert(RequestBound::starting_now(whole));
    request
}

/// The bound of one request: a bare 503 once `REQUEST_TIMEOUT` passed, or the answer that the route
/// asked for with [`RequestBound::answer_late_with`]. The timer is polled first, as the layer of
/// tower-http did, so a request that a stall delivers past the bound reaches no route where the
/// timer fired. A route that started work which outlasts the request asks for its own answer, so
/// that work is never hidden behind a 503 that says nothing. The body of the answer passes as the
/// route gave it.
async fn timeout(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let bound = request
        .extensions()
        .get::<RequestBound>()
        .cloned()
        .unwrap_or_else(|| RequestBound::starting_now(REQUEST_TIMEOUT));
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(bound.until) => match bound.late.get() {
            Some(late) => late(),
            None => {
                let mut answer = axum::response::Response::default();
                *answer.status_mut() = axum::http::StatusCode::SERVICE_UNAVAILABLE;
                answer
            }
        },
        answer = next.run(request) => answer,
    }
}

/// The headers of every answer of every door. The socket gets them too, because a store must not
/// keep a forgery token whichever door it came through. A JSON answer opened as a page runs
/// nothing.
async fn answer_headers(mut answer: axum::response::Response) -> axum::response::Response {
    door_headers(&mut answer);
    answer
}

/// Put the headers of every answer on `answer`, for an answer that the accept loop of a TCP door
/// makes outside the router.
pub(crate) fn door_headers(answer: &mut axum::response::Response) {
    use axum::http::{HeaderValue, header};
    let headers = answer.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
}

/// The answer for a path this server does not serve.
async fn unknown(method: axum::http::Method, uri: axum::http::Uri) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    problem::Problem::not_found(format!("this server serves no {method} {uri}")).into_response()
}

/// The answer for a method a path does not take.
///
/// It reads the door, so a router built without the layer of its door answers 500 here too, and a
/// test of the real router through it proves the layer.
async fn wrong_method(
    _door: FromDoor,
    matched: Option<axum::extract::MatchedPath>,
    method: axum::http::Method,
    uri: axum::http::Uri,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let mut answer = problem::Problem::new(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        "method-not-allowed",
        "That path does not take that method",
        format!("{uri} does not answer {method}"),
    )
    .into_response();
    // RFC 9110 section 15.5.6: a 405 names the methods that the path takes. `ROUTES` names them,
    // so the header holds whatever axum would have written.
    if let Some(allow) = matched.and_then(|matched| guard::allow(matched.as_str()))
        && let Ok(value) = axum::http::HeaderValue::from_str(&allow)
    {
        answer
            .headers_mut()
            .insert(axum::http::header::ALLOW, value);
    }
    answer
}

/// The largest request body this accepts, but for the import of a zone.
///
/// A config file is kilobytes and a zone is bigger; this is room for a large zone
/// and a refusal past it. Without a limit, a request body is memory a caller
/// chooses the size of.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// The largest body of the import of a zone: one master file, the bound of a `records.zone`
/// (`config::zone_import::MAX_IMPORT_BYTES`). Its route alone takes it, and the row of the route in
/// the guard bounds it, so a body one byte longer is a 413 before any handler.
pub const IMPORT_BODY: usize = 16 * 1024 * 1024;

/// How long one request may take.
///
/// A configuration change takes milliseconds and waits for one lock. Past this
/// something is wrong, and a caller waiting for ever cannot tell that from slow.
///
/// It holds the 10 seconds that `guard::body` gives a body to arrive, its wait for the budget
/// included, then `WRITE_TIMEOUT`, and 5 seconds more. So a slow body and a stuck change still
/// answer with the problem document of the change, never with the bare 503 of this layer. It
/// was 30 seconds, which a body and a change could use up together. Found by review.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);

/// How long one change may take before the answer says so.
///
/// Under `REQUEST_TIMEOUT`, so a change that is stuck answers with a problem
/// document that says the outcome is unknown, rather than with the layer's bare
/// 503 that says nothing.
pub const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

// Rights hold for a change as long as its request waits for it.
const _: () = assert!(config::RIGHTS_LAST.as_nanos() == WRITE_TIMEOUT.as_nanos());

/// A caller the kernel vouches for, on the other end of this socket.
///
/// The uid comes from `SO_PEERCRED`, which the kernel fills in at connect time. A
/// caller cannot claim a uid: there is no header for this, and nothing a client sends
/// reaches it. The extension only exists on a connection whose uid the accept loop
/// already accepted, so a handler that finds one is holding a decision and not a claim.
/// And only on a request of it that no browser can have sent: a request with `Origin`, a
/// header `Sec-Fetch-*`, or a host other than `localhost`, `127.0.0.1` or `[::1]` carries none,
/// whoever connected.
///
/// What it is for is the command line. `tadoru config apply` cannot take the state
/// root's lock while a server holds it, so it asks the server instead, and the uid the
/// server runs as is the one uid that could already do the same thing offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    /// Who connected, as the kernel reports them.
    pub uid: u32,
    /// Which process, when the platform says. For the log, and for nothing else.
    pub pid: Option<i32>,
}

impl Local {
    /// The name this caller goes into the audit trail under.
    ///
    /// A uid rather than a person. Turning one into a name needs the password
    /// database, and a management interface that reads that to write an audit row is
    /// a management interface with a new failure mode.
    pub fn actor(&self) -> String {
        format!("uid:{}", self.uid)
    }
}

/// The uid the kernel reports, whether or not the policy trusts it.
///
/// [`Local`] is a decision: it exists only for a uid this server acts on. This is the raw word of
/// the kernel, for the one thing that needs to tell callers apart without trusting any of them.
/// That is the failed-attempt limiter: keyed on a name alone, ten wrong passwords lock out
/// whoever owns the name, and keyed on the uid as well they lock out nobody else. A caller cannot
/// claim a uid, because there is no header for this. Found by review, which pointed out that the
/// group an operator grants the socket to is not the two uids [`Local`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
}

/// The mode the socket is given.
///
/// The owner and the service group, and nobody else. The socket takes the kernel's word for who the
/// caller is, so the mode is what limits who can call it.
pub const SOCKET_MODE: u32 = 0o660;

/// How many changes may be waiting for the write path at once.
///
/// A change takes milliseconds, so eight waiting is already more than a healthy
/// server has. Past this a caller is refused at once rather than joining a queue
/// nobody is emptying.
pub const WRITING_AT_ONCE: usize = 8;

/// How many checks may wait for the write path at once: half of [`WRITING_AT_ONCE`], so a save
/// always finds four places that no check can take. A check waits for the lock of the write path as
/// a save does. Before, eight checks that waited for a held lock took every place, and a save
/// answered `too-many-changes`. Review found it.
pub const CHECKING_AT_ONCE: usize = WRITING_AT_ONCE / 2;

/// How many looks for the trace of a journal under the id of a zone, for `journal` in the read of
/// one zone, may run at once on the threads of blocking work. A read that finds no place free does
/// not wait: its `journal` reads `true`.
pub const LOOKING_AT_ONCE: usize = 4;

/// How many reads of the signing of a zone may run at once. One more waits for a place, in its own
/// time.
pub const SIGNING_READS_AT_ONCE: usize = 4;

/// How many reads of the query log that its indexes do not answer alone run at once. On the
/// longest names, one page of such a read took 86 to 200 milliseconds, and eight at once about 1.1
/// seconds each. Two keep each page near the time of one.
pub const SCANNING_AT_ONCE: usize = 2;

/// How long a read that [`SCANNING_AT_ONCE`] limits waits in turn for a place before it answers
/// 429 `busy`: about five pages of the worst case. The waits are served in
/// order, but a read behind many others can still get none.
pub const SCANNING_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// How many passwords this server hashes at once.
///
/// Four. Each one takes 19 MiB and about 100 milliseconds, so four is 76 MiB and
/// four cores at worst. A caller behind them waits rather than being refused: a
/// login is not a request to drop.
pub const HASHING_AT_ONCE: usize = 4;

/// The socket's name inside the runtime directory.
pub const SOCKET: &str = "api.sock";

/// Serve the API on a Unix domain socket until the task is cancelled.
///
/// A socket left by a process that died is taken over. Nothing is listening on
/// it, so it is a name and not a service, and refusing to start until somebody
/// deletes a file by hand helps nobody. The state root's own lock is what stops
/// two servers of one state root, and it is taken before this.
///
/// A socket that answers is left alone, and this fails instead.
pub async fn serve(runtime_dir: &std::path::Path, state: ApiState) -> std::io::Result<()> {
    listening_on(runtime_dir).await?.serve(state).await
}

/// A socket that is bound and not yet serving.
///
/// Two steps rather than one, so a caller can bind before it says the server is
/// ready. Binding inside `serve` meant the start logged "tadoru started" and then
/// found the socket taken, which is a readiness message for a server that is about
/// to stop. Found by review.
#[derive(Debug)]
pub struct Listening {
    listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
    /// Which uid this process runs as, read from the socket it just made.
    ///
    /// There is no way in the standard library to ask for the current uid, and this
    /// crate has no `libc`. A file this process created carries the answer, so the
    /// private socket is read before the rename: reading the published name instead
    /// would read whatever another starter renamed there. Found by review.
    owner: Option<u32>,
}

/// Take the socket in the runtime directory.
pub async fn listening_on(runtime_dir: &std::path::Path) -> std::io::Result<Listening> {
    let path = runtime_dir.join(SOCKET);
    let Bound { listener, owner } = bind(&path).await?;
    Ok(Listening {
        listener,
        path,
        owner,
    })
}

/// A bound socket, and the uid that made it.
struct Bound {
    listener: tokio::net::UnixListener,
    owner: Option<u32>,
}

impl Listening {
    /// Where it is, for the message that says so.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Answer on it until the task is cancelled.
    pub async fn serve(self, state: ApiState) -> std::io::Result<()> {
        let Self {
            listener,
            path,
            owner,
        } = self;
        // The published name, not the listener's own: the socket is bound under a
        // private name and renamed into place, so its own address is the name nobody
        // calls.
        say_listening(&path, owner);
        routes::ready();
        serve_on(listener, state, owner).await
    }
}

/// The line that says the socket is up, with the uid as a bare number.
///
/// A uid that could not be read is a warning instead. No caller then matches the owner, so only
/// root reaches the API without a token. Every other caller logs in, as a client off the machine
/// does.
fn say_listening(path: &std::path::Path, owner: Option<u32>) {
    match owner {
        Some(uid) => {
            tracing::info!(socket = %path.display(), owner = uid, "the management API is listening");
        }
        None => tracing::warn!(
            socket = %path.display(),
            "the management API is listening, and the owner of the socket could not be read, so \
             only root uses it without a token"
        ),
    }
}

/// The accept loop.
async fn serve_on(
    listener: tokio::net::UnixListener,
    state: ApiState,
    owner: Option<u32>,
) -> std::io::Result<()> {
    let bounds = SocketBounds::SERVER;
    serve_app_on(listener, router(state, Door::Socket), owner, bounds).await
}

/// How long a connection of the socket gives a leased body, and how long its close may take.
#[derive(Debug, Clone, Copy)]
struct SocketBounds {
    leased: std::time::Duration,
    shutdown: std::time::Duration,
}

impl SocketBounds {
    /// The bounds of the server.
    const SERVER: Self = Self {
        leased: logs::LEASED_DELIVERY,
        shutdown: tcp::SHUTDOWN_BOUND,
    };
}

/// [`serve_on`], with the router `app`, which a test can give a route of its own.
async fn serve_app_on(
    listener: tokio::net::UnixListener,
    app: Router,
    owner: Option<u32>,
    bounds: SocketBounds,
) -> std::io::Result<()> {
    // No accept error ends the loop: an error about one peer, or a run of too many open files,
    // would otherwise end the management API with it. The rule is the one of the doors.
    let mut failures = tcp::Failures::default();
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => {
                failures.cleared();
                accepted
            }
            Err(error) => {
                failures.absorb(&error).await;
                continue;
            }
        };
        // Who is on the other end, decided here and once per connection. The policy
        // lives beside the uid that owns the socket, and a connection this refuses
        // carries no extension at all, so a handler cannot mistake a claim for a
        // decision. Each request of an accepted connection is asked once more, below.
        let local = accepted(&stream, owner);
        // And the kernel's word about the uid, kept apart from that decision. Every connection
        // carries it, because the limiter has to tell two untrusted callers apart.
        let peer = stream.peer_cred().ok().map(|credential| Peer {
            uid: credential.uid(),
        });
        let service = app.clone();
        tokio::spawn(async move {
            // The deadline of each page of the log that this connection serves. The transport
            // counts its flushes for it, so a leased page keeps its lease until its last bytes
            // left the buffer of HTTP, or until the connection drops.
            let watch = logs::Watch::leasing(bounds.leased);
            let io = hyper_util::rt::TokioIo::new(watch.io(stream));
            let watched = watch.clone();
            // One connection, one task. `hyper` serves the router directly rather
            // than through a TCP-shaped helper, because this listener has no
            // addresses and no TLS.
            let served = hyper::server::conn::http1::Builder::new().serve_connection(
                io,
                hyper::service::service_fn(move |mut request| {
                    let service = service.clone();
                    // The kernel's word counts only for a request that no browser can have sent,
                    // so a bridge from a TCP port to this socket does not pass it on to each page
                    // of a browser. The guard and every handler read the extension, so this one
                    // answer is theirs too.
                    let counts = crate::auth::kernels_word_counts(request.uri(), request.headers());
                    if let Some(local) = local.filter(|_| counts) {
                        request.extensions_mut().insert(local);
                    }
                    if let Some(peer) = peer {
                        request.extensions_mut().insert(peer);
                    }
                    request.extensions_mut().insert(watched.clone());
                    async move {
                        use tower::ServiceExt as _;
                        service.oneshot(request).await
                    }
                }),
            );
            tokio::pin!(served);
            // Set once a body was not taken in time. At this instant the connection drops,
            // whatever the client reads.
            let mut ends: Option<tokio::time::Instant> = None;
            loop {
                tokio::select! {
                    done = served.as_mut() => {
                        if let Err(error) = done {
                            tracing::debug!(%error, "an API connection ended");
                        }
                        break;
                    }
                    // A body that is not taken within its deadline loses its bytes at once, and the
                    // connection closes after its answer, within the shutdown bound of a door. The
                    // task holds the connection, so this works whatever the client reads. The arm
                    // stays live while the connection closes, and an expiry shortens a close and
                    // never lengthens it.
                    () = watch.expired() => {
                        let now = tokio::time::Instant::now();
                        // The bound counts from the deadline of the body, not from the moment
                        // that the task saw it pass.
                        let due = watch.overdue_since(now).unwrap_or(now);
                        let dropped = watch.drop_overdue(now);
                        tracing::debug!(
                            dropped,
                            "a body was not taken within its deadline, so its API connection \
                             closes"
                        );
                        let bound = due + bounds.shutdown;
                        match ends {
                            None => {
                                ends = Some(bound);
                                served.as_mut().graceful_shutdown();
                            }
                            Some(at) => ends = Some(at.min(bound)),
                        }
                    }
                    () = tokio::time::sleep_until(ends.unwrap_or_else(tokio::time::Instant::now)),
                        if ends.is_some() =>
                    {
                        tracing::debug!("an API connection outlived its close");
                        break;
                    }
                }
            }
        });
    }
}

/// Whether the kernel's word about this connection is worth acting on.
///
/// Two uids count: the one this process runs as, and root. The first is the only uid
/// that could already make these changes offline, because it owns the state root and
/// the lock that guards it. The second can become the first at will.
///
/// Everything else gets nothing, which includes the rest of the service group. Being
/// able to open the socket is not being able to change the configuration: the group is
/// how an operator reaches the API to log in, and a token or a session is what proves
/// them after that.
///
/// Two limits are worth stating rather than hiding. A binary that runs with the
/// service uid authenticates as the service uid, whatever real user started it, which
/// is what a set-user-ID binary does everywhere. And a process that hands its
/// connected socket to another process hands the decision with it, the same way a
/// leaked token travels. Both are the shape of connection-scoped authentication, and
/// review named them.
fn accepted(stream: &tokio::net::UnixStream, owner: Option<u32>) -> Option<Local> {
    let credential = stream.peer_cred().ok()?;
    let uid = credential.uid();
    if !trusted(uid, owner) {
        return None;
    }
    Some(Local {
        uid,
        pid: credential.pid(),
    })
}

/// Whether this uid is one of the two that count.
///
/// Separate from the socket so a test can ask the question without a connection. An
/// owner this cannot read trusts nobody: a policy that cannot tell who it is trusts
/// no caller rather than every caller.
fn trusted(uid: u32, owner: Option<u32>) -> bool {
    owner == Some(uid) || uid == 0
}

/// Take the socket, and take over one that nobody is answering on.
///
/// Nothing here unlinks the name. This binds a private name of its own and
/// **renames** it into place, which is one atomic step: two starters cannot each
/// decide the other's socket is dead and remove it. Review found that shape of
/// race in both of the obvious orders, unlinking a live socket in each.
///
/// A connection that is refused, or a name that is not there, means nobody is
/// serving. Any other failure means this cannot tell, and it refuses rather than
/// taking over: a socket somebody else owns answers `EACCES`, and treating that
/// as proof of death is how a live server loses its name.
///
/// One race is left, and it is left knowingly. Two servers starting at the same
/// instant, with different state roots and one runtime directory, both find the
/// name free and both rename onto it. The second one wins the name and the first
/// keeps a socket nobody can reach, which it says in its log. Closing it needs a
/// lock over the whole probe and rename, which needs file locking this workspace
/// does not depend on. The case it would protect against is a misconfiguration:
/// two servers of one installation are already stopped by the state root's lock,
/// and DNS is unaffected either way.
async fn bind(path: &std::path::Path) -> std::io::Result<Bound> {
    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{} is already being served", path.display()),
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) => {}
        Err(error) => {
            return Err(std::io::Error::new(
                error.kind(),
                format!(
                    "cannot tell whether {} is being served: {error}",
                    path.display()
                ),
            ));
        }
    }

    // One name per process, so two starters do not fight over the private one
    // either.
    let mine = path.with_extension(format!("{}", std::process::id()));
    let _ = std::fs::remove_file(&mine);
    let listener = tokio::net::UnixListener::bind(&mine)?;

    // The mode goes on before the rename, so the socket is never reachable at its
    // published name with anything wider than this.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) =
            std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(SOCKET_MODE))
        {
            let _ = std::fs::remove_file(&mine);
            return Err(error);
        }
    }

    let ours = inode(&mine);
    // The uid that made this file, read before the rename. It is this process's own
    // uid, which the standard library cannot be asked for directly. Reading the
    // published name after the rename would read whatever another starter put there.
    // Found by review.
    let owner = owner_of(&mine);
    if let Err(error) = std::fs::rename(&mine, path) {
        let _ = std::fs::remove_file(&mine);
        return Err(error);
    }

    // Whether the name still points at this socket. It is a check and not a fix:
    // by the time this reads it, another starter can have taken the name, and all
    // this can do is say so instead of leaving a server unreachable in silence.
    if ours.is_some() && inode(path) != ours {
        tracing::error!(
            socket = %path.display(),
            "another process took the API socket while this one was starting, so \
             this server is not reachable on it"
        );
    }
    Ok(Bound { listener, owner })
}

/// Which uid owns a file, or `None` when that cannot be read.
#[cfg(unix)]
fn owner_of(path: &std::path::Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::metadata(path).ok().map(|metadata| metadata.uid())
}

#[cfg(not(unix))]
fn owner_of(_path: &std::path::Path) -> Option<u32> {
    None
}

/// Which file a name points at, or `None` when that cannot be read.
#[cfg(unix)]
fn inode(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::metadata(path).ok().map(|metadata| metadata.ino())
}

#[cfg(not(unix))]
fn inode(_path: &std::path::Path) -> Option<u64> {
    None
}

/// Refuse an address of `console_listen` in a build without the feature `console`, which holds no
/// console file. The
/// binary calls it only in such a build. It is here in every build, so a binary whose `api` gained
/// the feature some other way still compiles, and refuses rather than serves.
pub fn refuse_console_not_served(address: std::net::SocketAddr) -> String {
    format!(
        "console_listen names {address}, and this build holds no console. Build with the console \
         feature, or use api_listen"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod testing {
    use tadoru_core::UnixSeconds;

    /// The start of the query log of a test, whose drop stops the log, and the manual clock of
    /// that log, which only the test steps.
    pub(crate) type LogHold = Arc<HeldLog>;

    /// The wall clock of the query log of the fixture at its start, in milliseconds: just after
    /// its two rows, which are of the first hour of 1970.
    #[cfg(debug_assertions)]
    pub(crate) const LOG_NOW: i64 = 3_000;

    /// The query log of the fixture: its placer, whose drop stops the log, and its clock. A
    /// ticker steps the clock a second each 50 ms, so the intake shows a row within a moment, a
    /// flush comes each 3 seconds, and an hour takes 3 minutes. A test steps it further at once.
    pub(crate) struct HeldLog {
        _placer: std::sync::Mutex<query_log::Placer>,
        /// The store, for the waits of the steps.
        #[cfg(debug_assertions)]
        store: query_log::LogStore,
        /// The clock of the log. The flushes, the close of an hour and the prune wait for its
        /// steps. A build with no debug assertions has no manual clock, and runs no test.
        #[cfg(debug_assertions)]
        clock: Arc<query_log::flow::Manual>,
        /// The steps of a second of the clock each 50 ms, so the rows that a test sends show.
        #[cfg(debug_assertions)]
        _ticking: query_log::testing::Ticking,
    }

    impl HeldLog {
        /// Step the clock of the log by `by`, and wait until its writer ended every turn that the
        /// step asked for.
        #[cfg(debug_assertions)]
        pub(crate) fn step(&self, by: std::time::Duration) {
            query_log::testing::step_store(&self.clock, by);
        }

        /// The wall clock of the log, in milliseconds.
        #[cfg(debug_assertions)]
        pub(crate) fn now_ms(&self) -> i64 {
            self.clock.wall_ms()
        }

        /// Step the clock of the log to `wall_ms`, where that is later, and wait for its writer.
        #[cfg(debug_assertions)]
        pub(crate) fn step_to(&self, wall_ms: i64) {
            let by = u64::try_from(wall_ms.saturating_sub(self.now_ms())).unwrap_or(0);
            self.step(std::time::Duration::from_millis(by));
        }

        /// Step the clock of the log to a second past the end of the hour that it is in, so the
        /// writer closes that hour, and wait for the writer: the counts of the hour are then in
        /// the buckets, as a sealed hour.
        #[cfg(debug_assertions)]
        pub(crate) fn close_hour(&self) {
            const HOUR_MS: i64 = 3_600_000;
            // Every row that the test sent is in the hour that closes: the intake took it and
            // published it. A row that shows after the close counts in the next seal, which no
            // read of the test sees.
            query_log::testing::until_published(&self.store, &self.clock);
            let into = self.clock.wall_ms().rem_euclid(HOUR_MS);
            let by = u64::try_from(HOUR_MS - into + 1_000).unwrap_or(0);
            self.step(std::time::Duration::from_millis(by));
        }
    }

    /// The store of the query log of the fixture, on the disk of `state_root`, with every column
    /// stored.
    #[cfg(debug_assertions)]
    fn log_of_the_fixture(state_root: &std::path::Path) -> (query_log::Running, LogHeld) {
        let clock = query_log::flow::Manual::at(LOG_NOW);
        let running =
            query_log::testing::store_on_disk_at(state_root, query_log::Privacy::STORE_ALL, &clock);
        (running, clock)
    }

    #[cfg(not(debug_assertions))]
    fn log_of_the_fixture(state_root: &std::path::Path) -> (query_log::Running, LogHeld) {
        let running = query_log::testing::store_on_disk(state_root, query_log::Privacy::STORE_ALL);
        (running, ())
    }

    #[cfg(debug_assertions)]
    type LogHeld = Arc<query_log::flow::Manual>;
    #[cfg(not(debug_assertions))]
    type LogHeld = ();

    /// A router of a test for the deadline of a delivery: `GET /page` gives 8 MiB to the
    /// [`crate::logs::Watch`] of its connection with the deadline `deadline` from now, and answers
    /// the body that the watch hands back. `GET /page?ms=N` takes a deadline of `N` milliseconds.
    /// `GET /hold` answers once the test lets it, and `GET /ok` at once. The test reads whether the
    /// bytes of a page are alive through [`Stall::page`] and [`Stall::pages`].
    pub(crate) struct Stall {
        pages: std::sync::Arc<std::sync::Mutex<Vec<std::sync::Weak<()>>>>,
        release: std::sync::Arc<tokio::sync::Notify>,
        deadline: std::time::Duration,
    }

    /// The bytes of `GET /page`, and the token that says whether they are alive.
    struct Owned {
        octets: Vec<u8>,
        _alive: std::sync::Arc<()>,
    }

    impl AsRef<[u8]> for Owned {
        fn as_ref(&self) -> &[u8] {
            &self.octets
        }
    }

    impl Stall {
        /// The octets of a page, far past the buffers of a socket and the windows of HTTP/2.
        pub(crate) const PAGE: usize = 8 * 1024 * 1024;

        pub(crate) fn new(deadline: std::time::Duration) -> Self {
            Self {
                pages: std::sync::Arc::default(),
                release: std::sync::Arc::default(),
                deadline,
            }
        }

        /// The token of the last page that `GET /page` built. Panics where none was built yet.
        pub(crate) fn page(&self) -> std::sync::Weak<()> {
            self.pages
                .lock()
                .unwrap()
                .last()
                .cloned()
                .expect("a page was built")
        }

        /// The tokens of the pages that `GET /page` built, in the order of their builds.
        pub(crate) fn pages(&self) -> Vec<std::sync::Weak<()>> {
            self.pages.lock().unwrap().clone()
        }

        /// Let the requests of `GET /hold` answer.
        pub(crate) fn release(&self) {
            self.release.notify_waiters();
        }

        pub(crate) fn router(&self) -> axum::Router {
            use axum::routing::get;
            let page = std::sync::Arc::clone(&self.pages);
            let release = std::sync::Arc::clone(&self.release);
            let deadline = self.deadline;
            axum::Router::new()
                .route(
                    "/page",
                    get(
                        move |axum::Extension(watch): axum::Extension<crate::logs::Watch>,
                              axum::extract::RawQuery(query): axum::extract::RawQuery| {
                            let page = std::sync::Arc::clone(&page);
                            let deadline = query
                                .as_deref()
                                .and_then(|query| query.strip_prefix("ms="))
                                .and_then(|ms| ms.parse().ok())
                                .map_or(deadline, std::time::Duration::from_millis);
                            async move {
                                let alive = std::sync::Arc::new(());
                                page.lock().unwrap().push(std::sync::Arc::downgrade(&alive));
                                let owned = Owned {
                                    octets: vec![b'x'; Self::PAGE],
                                    _alive: alive,
                                };
                                axum::body::Body::new(
                                    watch
                                        .register_by(owned, tokio::time::Instant::now() + deadline),
                                )
                            }
                        },
                    ),
                )
                .route(
                    "/hold",
                    get(move || {
                        let release = std::sync::Arc::clone(&release);
                        async move {
                            release.notified().await;
                            "held"
                        }
                    }),
                )
                .route("/ok", get(|| async { "ok" }))
        }
    }

    /// A store of the query log on the disk of a temporary directory with 1,000 rows of long
    /// names: a page of every row is far past the windows of a stream of HTTP/2 and of QUIC.
    #[cfg(debug_assertions)]
    pub(crate) async fn filled_log() -> (tempfile::TempDir, query_log::Running) {
        let dir = tempfile::tempdir().unwrap();
        let running = query_log::testing::store_on_disk(dir.path(), query_log::Privacy::STORE_ALL);
        let long = "x".repeat(200);
        for n in 0..1000_i64 {
            let mut facts = query_log::testing::facts(1_000 + n, 1, 0, query_log::Source::Cache);
            facts.name = Some(query_log::testing::name(&format!(
                "host-{n}-{long}.example."
            )));
            running.log.record_stamped(query_log::testing::row(facts));
        }
        let store = running.store.clone();
        tokio::task::spawn_blocking(move || query_log::testing::until_rows(&store, 1000))
            .await
            .unwrap();
        (dir, running)
    }

    /// A router of a test whose `GET /leased` answers a page of every row of `store` as a leased
    /// body, held by the watch of its connection with the deadline `deadline` from now.
    #[cfg(debug_assertions)]
    pub(crate) fn leased_router(
        store: query_log::LogStore,
        deadline: std::time::Duration,
    ) -> axum::Router {
        leased_router_by(store, Some(deadline))
    }

    /// [`leased_router`] with the deadline that the routes of the log give a leased body,
    /// through the same registration.
    #[cfg(debug_assertions)]
    pub(crate) fn leased_router_as_served(store: query_log::LogStore) -> axum::Router {
        leased_router_by(store, None)
    }

    #[cfg(debug_assertions)]
    fn leased_router_by(
        store: query_log::LogStore,
        deadline: Option<std::time::Duration>,
    ) -> axum::Router {
        use axum::response::IntoResponse as _;
        axum::Router::new().route(
            "/leased",
            axum::routing::get(
                move |axum::Extension(watch): axum::Extension<crate::logs::Watch>| {
                    let store = store.clone();
                    async move {
                        let flow = store.flow().unwrap();
                        let mut body = tokio::task::spawn_blocking(move || {
                            let filter = query_log::Filter::default();
                            flow.page(&query_log::Ask {
                                from: i64::MIN,
                                to: i64::MAX,
                                order: query_log::Order {
                                    sort: query_log::Sort::Time,
                                    direction: query_log::Direction::Descending,
                                },
                                cursor: query_log::Cursor::Newest,
                                limit: 1000,
                                filter: &filter,
                            })
                            .unwrap()
                        })
                        .await
                        .unwrap();
                        let next = move || body.next_chunk();
                        let delivery = match deadline {
                            Some(deadline) => watch
                                .register_leased_by(next, tokio::time::Instant::now() + deadline),
                            None => watch.register_leased(next),
                        };
                        let mut answer = axum::body::Body::new(delivery).into_response();
                        answer.extensions_mut().insert(crate::logs::Leased);
                        answer
                    }
                },
            ),
        )
    }

    /// Wait, within `at_most`, until `done` holds, and say whether it did.
    pub(crate) async fn within(at_most: std::time::Duration, done: impl Fn() -> bool) -> bool {
        tokio::time::timeout(at_most, async {
            while !done() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    /// [`crate::router`] for a test, with a peer of `192.0.2.9` in every request of a TCP door
    /// that carries none, as the accept loop of the door gives one. A test of a missing peer builds
    /// the router itself.
    pub(crate) fn router(state: ApiState, door: Door) -> axum::Router {
        let router = crate::router(state, door);
        match door {
            Door::Socket => router,
            Door::Api | Door::Console => with_peer(router),
        }
    }

    /// `router` with a peer of `192.0.2.9` in every request that carries none.
    pub(crate) fn with_peer(router: axum::Router) -> axum::Router {
        async fn insert_peer(mut request: axum::extract::Request) -> axum::extract::Request {
            if request
                .extensions()
                .get::<crate::guard::DoorPeer>()
                .is_none()
            {
                request.extensions_mut().insert(crate::guard::DoorPeer::new(
                    tadoru_core::PeerAddress::new(std::net::SocketAddr::from((
                        [192, 0, 2, 9],
                        40000,
                    )))
                    .expect("not mapped"),
                ));
            }
            request
        }
        router.layer(axum::middleware::map_request(insert_peer))
    }

    use tadoru_core::Secret;

    use super::*;

    /// What a capture of the log kept.
    #[derive(Clone, Default)]
    pub(crate) struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Kept {
        /// The text of every line kept so far.
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Capture the log of this thread, at `info` and above, until the guard is dropped.
    pub(crate) fn capture() -> (Kept, tracing::subscriber::DefaultGuard) {
        capture_as(false)
    }

    /// [`capture`] in the text form or the JSON form of the log.
    pub(crate) fn capture_as(json: bool) -> (Kept, tracing::subscriber::DefaultGuard) {
        // A second dispatcher for the whole binary, so a callsite that another test thread meets
        // first is not read as never wanted (`crate::setup`, the test of the setup token).
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let kept = Kept::default();
        let sink = kept.clone();
        let builder = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || sink.clone());
        let guard = match json {
            true => tracing::subscriber::set_default(builder.json().finish()),
            false => tracing::subscriber::set_default(builder.finish()),
        };
        (kept, guard)
    }

    /// The token every test calls with. Not a secret: it exists for the length of
    /// one temporary directory.
    pub(crate) const TOKEN: &str =
        "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// A verifier a password can be checked against, made once for this test binary.
    ///
    /// A made-up string will not do: whether an account can log in is whether a password
    /// can be checked against its stored verifier, so an unparseable one is an account
    /// nobody can log into and no administrator. Hashing costs about
    /// a tenth of a second, so it happens once here rather than per test.
    pub(crate) fn verifier() -> &'static str {
        static REAL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            tadoru_core::hash_password(&Secret::new("a long enough passphrase"))
                .expect("this build can hash a password")
        });
        &REAL
    }

    /// A server nobody can log into yet, with a setup token written.
    ///
    /// This is a first boot: the store holds no account, which is the state that the setup token
    /// exists for.
    pub(crate) fn fresh() -> (tempfile::TempDir, ApiState, Arc<ConfigManager>, Secret) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();

        let live = Arc::new(Live::starting());
        let manager = Arc::new(
            ConfigManager::open(&roots)
                .unwrap()
                .with_live(Arc::clone(&live)),
        );
        manager.adopt(UnixSeconds::new(100)).unwrap();

        let store = Arc::new(state::testing::auth_store(&roots.state.path).unwrap());
        // The real clock, because the handler under test reads the real clock and a
        // token stamped in 1970 is a token that expired.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            });
        let crate::setup::Setup::Written(token) = crate::setup::ensure(
            &roots.state.path,
            &store,
            tadoru_core::UnixSeconds::new(now),
        )
        .unwrap() else {
            panic!("a first boot needs a setup token");
        };

        let state = ApiState {
            config: Arc::clone(&manager),
            live,
            auth: store,
            seal_key: None,
            attempts: Arc::new(auth::Attempts::default()),
            auth_reads: Arc::default(),
            waits: Waits::SERVER,
            writing: Arc::new(tokio::sync::Semaphore::new(WRITING_AT_ONCE)),
            checking: Arc::new(tokio::sync::Semaphore::new(CHECKING_AT_ONCE)),
            looking: Arc::new(tokio::sync::Semaphore::new(LOOKING_AT_ONCE)),
            signing_reads: Arc::new(tokio::sync::Semaphore::new(SIGNING_READS_AT_ONCE)),
            hashing: Arc::new(tokio::sync::Semaphore::new(HASHING_AT_ONCE)),
            comparing: difference::places(),
            narrowing: difference::places(),
            scanning: Arc::new(tokio::sync::Semaphore::new(SCANNING_AT_ONCE)),
            bodies: Arc::default(),
            queries: None,
            _log_hold: None,
            query_log: None,
            blocking: None,
            switch: Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On)),
            cache: None,
            upstreams: None,
            search: None,
            dns_client: None,
            signatures: None,
            clock: None,
            zone_clock: None,
            expiry: None,
            signing: None,
            signing_looks: None,
            lifted: Arc::default(),
            anchors: None,
            certificates: None,
            discovery: None,
            secrets: None,
            tsig_keys: None,
            sign_in: None,
            listener_devices: None,
            node_secrets: None,
            transfer_identity: None,
            tsig_control: None,
            stubs_in_force: Published::default(),
            stub_refresh: None,
            secondary_refresh: None,
            anames: Published::default(),
            info: None,
            serving: None,
            logs: None,
            debug_report: None,
        };
        (dir, state, manager, token)
    }

    /// A server with one adopted generation, an administrator, and a token that
    /// acts as them. The directory is returned because dropping it deletes
    /// everything.
    pub(crate) fn served() -> (tempfile::TempDir, ApiState, Arc<ConfigManager>, String) {
        served_as(tadoru_core::Role::Admin)
    }

    /// The same, with a caller of the role given. The query log's writer is
    /// stopped, which flushes the rows it was given.
    pub(crate) fn served_as(
        role: tadoru_core::Role,
    ) -> (tempfile::TempDir, ApiState, Arc<ConfigManager>, String) {
        let (dir, state, manager, token, writer) = served_with_writer(role);
        drop(writer);
        (dir, state, manager, token)
    }

    /// The same again, with the writer handed back rather than stopped.
    ///
    /// For a test about a redaction, which goes **through** the writer thread and
    /// needs it running.
    pub(crate) fn served_with_writer(
        role: tadoru_core::Role,
    ) -> (
        tempfile::TempDir,
        ApiState,
        Arc<ConfigManager>,
        String,
        LogHold,
    ) {
        served_holding(role, Arc::default())
    }

    /// A write path that a test can hold: the check before a generation is published counts
    /// itself in `entered`, then waits while `held` is set. A test waits on `entered` to know that
    /// a change holds the lock of the applier, rather than on time.
    ///
    /// While `refusing` is set, both halves of the preflight refuse a set with `max_retries = 7`,
    /// as the binary refuses a certificate file that does not read, for a test of the dry run. A
    /// set with `max_retries = 8` they refuse as a rule of the node, which names no setting of
    /// `node.toml`.
    #[derive(Debug, Default)]
    pub(crate) struct Hold {
        pub(crate) held: std::sync::atomic::AtomicBool,
        pub(crate) entered: std::sync::atomic::AtomicUsize,
        /// Set, the next check puts a directory where the pointer of the generations is, and
        /// clears this. The check runs before the stage, so that change stages and then fails to
        /// write the pointer: a change refused after its stage, whose row says `failed`.
        pub(crate) pointer_in_the_way: std::sync::atomic::AtomicBool,
        pub(crate) refusing: std::sync::atomic::AtomicBool,
        /// Set, the first adoption is refused, as a build without the console refuses
        /// `console_listen`, and the next one is taken.
        pub(crate) refuse_adoption: std::sync::atomic::AtomicBool,
        /// Set, both halves of the preflight panic for a set with `max_retries = 9`, with a
        /// sentinel in the message, for a test of an answer to a task that panicked.
        pub(crate) panicking: std::sync::atomic::AtomicBool,
    }

    impl Hold {
        /// The refusal of the preflight where `refusing` is set, of both halves alike.
        fn refusal(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
            #[allow(clippy::panic)]
            if self.panicking.load(std::sync::atomic::Ordering::SeqCst)
                && snapshot.server.max_retries() == 9
            {
                panic!("hunter2-payload of a check that panics");
            }
            if self.refusing.load(std::sync::atomic::Ordering::SeqCst)
                && snapshot.server.max_retries() == 7
            {
                return Err(config::MachineRefusal::Certificate(
                    config::command::SettingRefusal::new(
                        "tls_certificate_file",
                        "the certificate file does not read",
                    ),
                ));
            }
            if self.refusing.load(std::sync::atomic::Ordering::SeqCst)
                && snapshot.server.max_retries() == 8
            {
                return Err(config::MachineRefusal::Node(String::from(
                    "server.toml: a forwarder points back at this server",
                )));
            }
            Ok(())
        }
    }

    /// The same, with a write path that `hold` can hold. For a test of what a route answers while
    /// the write path is held.
    pub(crate) fn served_holding(
        role: tadoru_core::Role,
        hold: Arc<Hold>,
    ) -> (
        tempfile::TempDir,
        ApiState,
        Arc<ConfigManager>,
        String,
        LogHold,
    ) {
        served_holding_under(role, hold, false)
    }

    /// [`served_holding`], with the roots written relative to the current directory where
    /// `relative` is set, as a root of `--data ./data` is.
    pub(crate) fn served_holding_under(
        role: tadoru_core::Role,
        hold: Arc<Hold>,
        relative: bool,
    ) -> (
        tempfile::TempDir,
        ApiState,
        Arc<ConfigManager>,
        String,
        LogHold,
    ) {
        let dir = tempfile::tempdir().unwrap();
        // The path of the temporary directory from the current one: up to `/`, then down.
        let base = match relative {
            true => std::env::current_dir()
                .unwrap()
                .components()
                .skip(1)
                .map(|_| std::path::Component::ParentDir)
                .collect::<std::path::PathBuf>()
                .join(dir.path().strip_prefix("/").unwrap()),
            false => dir.path().to_path_buf(),
        };
        let decided = |name: &str| config::Decided {
            path: base.join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();

        let live = Arc::new(Live::starting());
        let pointer = roots.state.path.join("generations").join("current");
        let checking = Arc::clone(&hold);
        let adopting = Arc::clone(&hold);
        let manager = Arc::new(
            ConfigManager::open(&roots)
                .unwrap()
                .with_live(Arc::clone(&live))
                .with_preflight(Box::new(move |snapshot: &settings::Snapshot| {
                    hold.entered
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if hold
                        .pointer_in_the_way
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                    {
                        std::fs::remove_file(&pointer).unwrap();
                        std::fs::create_dir_all(pointer.join("in-the-way")).unwrap();
                    }
                    while hold.held.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    if hold
                        .refuse_adoption
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                    {
                        return Err(config::MachineRefusal::Node(String::from(
                            "this build holds no console",
                        )));
                    }
                    hold.refusal(snapshot)
                }))
                .with_check(Box::new(move |snapshot: &settings::Snapshot| {
                    checking.refusal(snapshot)
                })),
        );
        if adopting
            .refuse_adoption
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            manager.adopt(UnixSeconds::new(90)).unwrap_err();
        }
        manager.adopt(UnixSeconds::new(100)).unwrap();

        let store = state::testing::auth_store(&roots.state.path).unwrap();
        // An administrator as well as the caller, so a test that removes or demotes
        // the caller is not a test about the last administrator.
        let by = tadoru_core::Acting::cli("test", "test");
        store
            .create_account(
                "keeper",
                tadoru_core::Role::Admin,
                None,
                Some(verifier()),
                state::Vouch::Host,
                &by,
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        let tester = store
            .create_account(
                "tester",
                role,
                None,
                Some(verifier()),
                state::Vouch::Host,
                &by,
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();

        // A known token, so a test can send one without being handed it. Its
        // secret is written here and its hash is what the store keeps, which is
        // the same path a real token takes.
        let presented = tadoru_core::Presented::parse(TOKEN).expect("a token");
        let whole = tadoru_core::Secret::new(TOKEN);
        store
            .put_token(
                &state::Token {
                    id: presented.id,
                    verifier: tadoru_core::hash_token(&presented.secret),
                    kind: state::TokenKind::Api,
                    label: Some(String::from("the test's own")),
                    account: Some(tester.id.clone()),
                    created_at: UnixSeconds::new(100),
                    expires_at: None,
                    spent_at: None,
                },
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap();

        // A query log with two rows in it, so the range endpoint has something to
        // answer. The writer is kept alive by the returned directory's lifetime
        // through the store handle, and the rows are written before it is dropped.
        // What may be written, the way a running server's first commit says it.
        let (telemetry, clock) = log_of_the_fixture(&roots.state.path);
        // The older row is a blocked one, so the answer's blocking columns have a value to
        // carry. A row with every blocking column empty passes a test that drops one of them.
        // Found by review.
        for (at, name, source) in [
            (1_000, "one.example.", query_log::Source::Blocked),
            (2_000, "two.example.", query_log::Source::Forwarded),
        ] {
            let blocked = source == query_log::Source::Blocked;
            telemetry.log.record_stamped(query_log::testing::row(query_log::QueryFacts {
                client: Some(std::net::IpAddr::from([192, 0, 2, 7])),
                // The name of that client as well as its address, so a test about the
                // client column is a test about both columns the switch covers. Without
                // it, a redaction that left the name behind still passed. Found by review.
                client_name: Some(query_log::testing::client("kids-tablet")),
                client_group: Some(query_log::testing::group("kids")),
                // The load balancer that relayed it, the third column of who asked.
                via: Some(std::net::IpAddr::from([10, 0, 0, 5])),
                name: Some(query_log::testing::name(name)),
                answers: 1,
                block_origin: blocked.then_some(query_log::BlockOrigin::Group),
                block_group: blocked.then(|| query_log::testing::group("kids")),
                block_rule: blocked.then(|| String::from("*.one.example")),
                // The two columns a cloaked block adds, so a test about the answer's `chain`
                // has a chain to read. The column holds JSON text and the answer holds a list,
                // and a row with the column empty passes a route that drops it. Found by review.
                block_name: blocked.then(|| String::from("tracker.adtech.test.")),
                chain: blocked.then(|| String::from(r#"["one.example.","tracker.adtech.test."]"#)),
                // A code on the blocked row alone, so a route that drops the column fails.
                extended_errors: Some(query_log::testing::codes(if blocked { vec![15] } else { Vec::new() })),
                // The upstream on the forwarded row alone, which the name covers.
                upstream: (!blocked).then(|| query_log::testing::upstream("192.0.2.53:53")),
                // A path of two steps on the forwarded row, one with a zone and one without, and
                // a text that does not read on the blocked row, which answers no path.
                path: Some(if blocked {
                    String::from(r#"{"steps":[{"server":"#)
                } else {
                    String::from(concat!(
                        r#"{"steps":[{"server":"192.0.2.53:53","protocol":"udp","#,
                        r#""name":"two.example.","qtype":1,"answer":"timeout","queries":1,"#,
                        r#""elapsed_us":2000000,"for":"answer"},{"server":"192.0.2.54:853","#,
                        r#""protocol":"tls","zone":"example.","name":"two.example.","qtype":1,"#,
                        r#""answer":"answer","queries":2,"elapsed_us":9000,"for":"chain"}],"#,
                        r#""left_out":1}"#
                    ))
                }),
                // The transport and the AA bit on the forwarded row, and neither on the blocked
                // row, which reads as a row of an older build.
                transport: (!blocked).then_some(tadoru_core::Transport::Https),
                authoritative: (!blocked).then_some(false), ..query_log::testing::facts(at, 1, 0, source)
            }));
        }
        // A flush puts the two rows in a frame on the disk, so they count in what the log carries.
        #[cfg(debug_assertions)]
        let ticking = query_log::testing::tick(&clock);
        #[cfg(debug_assertions)]
        {
            query_log::testing::until_rows(&telemetry.store, 2);
            query_log::testing::step_store(&clock, query_log::flow::FLUSH_EVERY);
        }
        let writer: LogHold = Arc::new(HeldLog {
            _placer: std::sync::Mutex::new(telemetry.placer),
            #[cfg(debug_assertions)]
            store: telemetry.store.clone(),
            #[cfg(debug_assertions)]
            clock,
            #[cfg(debug_assertions)]
            _ticking: ticking,
        });
        #[cfg(not(debug_assertions))]
        let () = clock;

        let state = ApiState {
            config: Arc::clone(&manager),
            live,
            auth: Arc::new(store),
            seal_key: None,
            attempts: Arc::new(auth::Attempts::default()),
            auth_reads: Arc::default(),
            waits: Waits::SERVER,
            writing: Arc::new(tokio::sync::Semaphore::new(WRITING_AT_ONCE)),
            checking: Arc::new(tokio::sync::Semaphore::new(CHECKING_AT_ONCE)),
            looking: Arc::new(tokio::sync::Semaphore::new(LOOKING_AT_ONCE)),
            signing_reads: Arc::new(tokio::sync::Semaphore::new(SIGNING_READS_AT_ONCE)),
            hashing: Arc::new(tokio::sync::Semaphore::new(HASHING_AT_ONCE)),
            comparing: difference::places(),
            narrowing: difference::places(),
            scanning: Arc::new(tokio::sync::Semaphore::new(SCANNING_AT_ONCE)),
            bodies: Arc::default(),
            _log_hold: Some(Arc::clone(&writer)),
            query_log: Some(telemetry.log.clone()),
            blocking: None,
            queries: Some(telemetry.store),
            switch: Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On)),
            cache: None,
            upstreams: None,
            search: None,
            dns_client: None,
            signatures: None,
            clock: None,
            zone_clock: None,
            expiry: None,
            signing: None,
            signing_looks: None,
            lifted: Arc::default(),
            anchors: None,
            certificates: None,
            discovery: None,
            secrets: None,
            tsig_keys: None,
            sign_in: None,
            listener_devices: None,
            node_secrets: None,
            transfer_identity: None,
            tsig_control: None,
            stubs_in_force: Published::default(),
            stub_refresh: None,
            secondary_refresh: None,
            anames: Published::default(),
            info: None,
            serving: None,
            logs: None,
            debug_report: None,
        };
        (dir, state, manager, whole.expose().to_string(), writer)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tadoru_core::Revision;

    /// A writer that keeps what the log writes, for a test to read.
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The log line of a socket that is up, for an owner.
    fn listening_line(owner: Option<u32>) -> String {
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            say_listening(std::path::Path::new("/run/tadoru/api.sock"), owner);
        });
        String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
    }

    /// The uid is a bare number, and the line holds no `Some(` or `None`.
    #[test]
    fn the_listening_line_gives_the_uid_as_a_number() {
        let line = listening_line(Some(501));
        assert!(line.contains("owner=501"), "{line}");
        assert!(line.contains("INFO"), "{line}");
        assert!(!line.contains("Some(") && !line.contains("None"), "{line}");
    }

    /// A uid that could not be read is a warning that says what follows from it: a token for every
    /// caller but root.
    #[test]
    fn a_missing_uid_is_a_warning() {
        let line = listening_line(None);
        assert!(line.contains("WARN"), "{line}");
        assert!(line.contains("only root uses it without a token"), "{line}");
        assert!(!line.contains("owner=") && !line.contains("None"), "{line}");
    }

    /// Two uids count, and the rest of the service group does not.
    ///
    /// Being able to open the socket is not being able to change the configuration.
    /// The group reaches the API to log in, and a token or a session proves who is
    /// calling after that.
    #[test]
    fn only_the_owner_and_root_are_trusted() {
        assert!(trusted(998, Some(998)), "the uid the server runs as");
        assert!(
            trusted(0, Some(998)),
            "root, which can become that uid anyway"
        );
        assert!(
            !trusted(1000, Some(998)),
            "another user in the service group"
        );
        assert!(!trusted(999, Some(998)), "a neighbouring service account");
    }

    /// An owner nobody could read trusts nobody.
    ///
    /// The uid comes from the socket this process made. A platform that cannot say
    /// leaves the question unanswered, and an unanswered question is not a yes.
    #[test]
    fn an_unknown_owner_trusts_nobody() {
        assert!(!trusted(998, None));
        assert!(trusted(0, None), "root is trusted on its own account");
    }

    /// A local caller reaches the configuration and gets nowhere near the accounts.
    ///
    /// The whole point of the uid path is `tadoru config apply` against a running
    /// server. Making it an administrator would hand every process in the service uid
    /// the account routes for a workflow that does not need them.
    #[tokio::test]
    async fn a_local_caller_writes_the_configuration_and_not_the_accounts() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        let (_dir, state, _manager, _token) = testing::served();
        let local = Local {
            uid: 998,
            pid: None,
        };

        let with_local = |mut request: Request<Body>| {
            request.extensions_mut().insert(local);
            request
        };

        // A read, with nothing but the connection behind it.
        let answer = router(state.clone(), Door::Socket)
            .oneshot(with_local(
                Request::builder()
                    .uri("/api/server")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), 200, "a local caller reads the settings");

        // And a change.
        let answer = router(state.clone(), Door::Socket)
            .oneshot(with_local(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/server")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"max_retries\":4}"))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), 200, "a local caller changes the settings");

        // The accounts are not on this path at all.
        let answer = router(state.clone(), Door::Socket)
            .oneshot(with_local(
                Request::builder()
                    .uri("/api/accounts")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            answer.status(),
            401,
            "the account routes still want a credential"
        );

        // Without the extension, the same request is unauthenticated.
        let answer = router(state, Door::Socket)
            .oneshot(
                Request::builder()
                    .uri("/api/server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(answer.status(), 401, "a connection nobody vouched for");
    }

    /// The file's own text, for a caller that means to edit it.
    #[tokio::test]
    async fn a_text_read_answers_with_the_file_and_its_revision() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        let (_dir, state, _manager, token) = testing::served();
        let answer = router(state, Door::Socket)
            .oneshot(
                Request::builder()
                    .uri("/api/server")
                    .header("accept", "text/plain")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
        assert_eq!(
            answer
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert!(
            answer.headers().contains_key("etag"),
            "the text carries the revision to send back as If-Match"
        );
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("max_retries") || text.trim().is_empty() || text.starts_with('#'),
            "the answer is the file's text: {text}"
        );
    }

    /// The text read answers with the running file's bytes as they were recorded, and refuses a
    /// generation file that is not, with the answer a storage failure gets. The route reads the one
    /// file through `ConfigManager::file_of` rather than the whole generation, and the whole
    /// generation's reader served damaged bytes as if they were what runs.
    #[tokio::test]
    async fn a_text_read_is_the_running_file_as_recorded() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        let (_dir, state, manager, token) = testing::served();
        let revision = manager.generations().current().unwrap().unwrap();
        let read = |state: ApiState| {
            router(state, Door::Socket).oneshot(
                Request::builder()
                    .uri("/api/server")
                    .header("accept", "text/plain")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
        };

        let answer = read(state.clone()).await.unwrap();
        assert_eq!(answer.status(), 200);
        let tag = answer.headers().get("etag").cloned();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let running = &manager.files_of(revision).unwrap()[std::path::Path::new("server.toml")].0;
        assert_eq!(&body[..], &running[..]);

        let damage = |name: &str| {
            let copy = manager.generations().directory(revision).join(name);
            let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            std::fs::set_permissions(&copy, permissions).unwrap();
            std::fs::write(&copy, "# damaged on disk\n").unwrap();
        };

        // Another file of the generation damaged is no fault of this one. A link in its place,
        // which the reader of the whole generation refuses, so the read of the whole set
        // answered 500 here.
        let node = manager.generations().directory(revision).join("node.toml");
        std::fs::remove_file(&node).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("server.toml", &node).unwrap();
        let answer = read(state.clone()).await.unwrap();
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers().get("etag").cloned(), tag);
        let again = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(again, body);

        damage("server.toml");
        let answer = read(state).await.unwrap();
        assert_eq!(answer.status(), 500);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("damaged on disk"), "{text}");
        assert!(text.contains("does not match what was recorded"), "{text}");
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["type"], "/problems/storage", "{text}");
        assert_eq!(
            problem["title"], "The configuration could not be read",
            "{text}"
        );
        assert!(
            text.contains("Roll back to a revision that verifies, or restore from a backup"),
            "{text}"
        );
        let state_root = manager.roots().state.path.display().to_string();
        assert!(!text.contains(&state_root), "{text}");
        assert!(!text.contains("generations/"), "{text}");
    }

    /// A write while the server stops answers 503 with the problem type `stopping`, and makes no
    /// revision. A client retries a 503, and the change then goes to the server that is back.
    #[tokio::test]
    async fn a_write_while_the_server_stops_answers_stopping() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        let (_dir, state, manager, token) = testing::served();
        let before = manager.generations().current().unwrap();
        manager.close();
        let answer = router(state, Door::Socket)
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/server")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from("{\"max_retries\":4}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(answer.status(), 503);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["type"], "/problems/stopping", "{problem}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// `PATCH /api/server` changes one key of `[zones]` by its dotted name, and refuses the table
    /// sent whole as an object, the way it refuses a `[[forward]]`, with a problem that names the
    /// dotted form. `GET /api/server` answers with the table, so a client that sends the object
    /// it read back meets the refusal rather than a change it did not mean.
    #[tokio::test]
    async fn a_patch_changes_one_key_of_the_zone_defaults() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        let (_dir, state, manager, token) = testing::served();
        let patch = |state: ApiState, body: &'static str| {
            router(state, Door::Socket).oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/server")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
        };
        let running = || manager.generations().current().unwrap().unwrap();
        let text_of = |revision: u64| {
            String::from_utf8(
                manager.files_of(Revision::new(revision)).unwrap()
                    [std::path::Path::new("server.toml")]
                .0
                .clone(),
            )
            .unwrap()
        };
        let before = running();
        let shipped = text_of(before.value());

        let answer = patch(state.clone(), "{\"zones\":{\"default_ttl\":600}}")
            .await
            .unwrap();
        assert_eq!(answer.status(), 400);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("zones.default_ttl"), "{text}");
        assert_eq!(running(), before, "the refused object made a revision");
        assert_eq!(text_of(before.value()), shipped);

        let answer = patch(state.clone(), "{\"zones.default_ttl\":600}")
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
        assert_eq!(running(), before.value() + 1);
        assert_eq!(
            state.live.snapshot().server.zone_defaults().default_ttl(),
            600
        );
        let written = text_of(before.value() + 1);
        assert_eq!(
            written.lines().next(),
            shipped.lines().next(),
            "the banner moved"
        );
        assert!(written.contains("\n[zones]\n"), "{written}");
        assert!(!written.contains("# [zones]"), "{written}");
        assert!(written.contains("\ndefault_ttl = 600\n"), "{written}");

        // GET answers with every key of the table that has a value.
        let answer = router(state, Door::Socket)
            .oneshot(
                Request::builder()
                    .uri("/api/server")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let read: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let zones = read["zones"].as_object().expect("the table is answered");
        for key in [
            "default_ttl",
            "serial",
            "responsible",
            "soa_ttl",
            "refresh",
            "retry",
            "expire",
            "minimum",
            "query_from",
            "notify",
        ] {
            assert!(zones.contains_key(key), "{key} is missing: {read}");
        }
        assert_eq!(zones["default_ttl"], 600);
    }

    /// A key of `[zones]` that the shipped `server.toml` documents in prose alone, `ns_ttl` and
    /// `name_server`, is written by `PATCH /api/server` on that file, each from a fresh server, and
    /// the server runs it. It was refused, because no commented line of the key stood under
    /// `# [zones]`. Review found it.
    #[tokio::test]
    async fn a_patch_writes_a_key_that_the_shipped_file_documents_in_prose() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;

        for body in [
            "{\"zones.ns_ttl\":86400}",
            "{\"zones.name_server\":\"ns1.example.net\"}",
        ] {
            let (_dir, state, manager, token) = testing::served();
            let before = manager.generations().current().unwrap().unwrap();
            let answer = router(state.clone(), Door::Socket)
                .oneshot(
                    Request::builder()
                        .method("PATCH")
                        .uri("/api/server")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = answer.status();
            let text = axum::body::to_bytes(answer.into_body(), 1 << 20)
                .await
                .unwrap();
            assert_eq!(status, 200, "{body}: {}", String::from_utf8_lossy(&text));
            assert_eq!(
                manager.generations().current().unwrap().unwrap(),
                before.value() + 1,
                "{body}"
            );
            let snapshot = state.live.snapshot();
            let zones = snapshot.server.zone_defaults();
            match body.contains("ns_ttl") {
                true => assert_eq!(zones.ns_ttl(), Some(86400)),
                false => assert_eq!(
                    zones.name_server().map(ToString::to_string),
                    Some(String::from("ns1.example.net."))
                ),
            }
        }
    }

    /// The body of `PATCH /api/server` has a schema of its own, which lists each key of `[zones]`
    /// and `[audit]` by its dotted name and neither object, so a client built from the schema sends
    /// what the route takes. `GET` still answers with the objects.
    #[test]
    fn the_patch_body_names_the_dotted_keys() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        let patch = schemas["ServerPatch"]["properties"]
            .as_object()
            .expect("the PATCH body has properties");
        assert!(patch.contains_key("zones.default_ttl"), "{patch:?}");
        assert!(patch.contains_key("zones.query_from"), "{patch:?}");
        assert!(!patch.contains_key("zones"), "{patch:?}");
        assert!(patch.contains_key("audit.keep_days"), "{patch:?}");
        assert!(!patch.contains_key("audit"), "{patch:?}");
        assert!(patch.contains_key("max_retries"), "{patch:?}");
        assert!(
            schemas["Server"]["properties"]
                .as_object()
                .expect("the file has properties")
                .contains_key("zones")
        );
    }

    /// No two operations of the document share an `operationId`: the console generates one function
    /// per id, so two equal ids make one route unreachable (found when `read` named both
    /// `GET /api/info` and `GET /api/blocking/catalog`).
    #[test]
    fn every_operation_id_of_the_document_is_unique() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let mut seen = std::collections::BTreeMap::<String, String>::new();
        for (path, item) in document["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let Some(id) = operation["operationId"].as_str() else {
                    continue;
                };
                let here = format!("{method} {path}");
                if let Some(first) = seen.insert(id.to_owned(), here.clone()) {
                    panic!("operationId {id:?} names {first} and {here}");
                }
            }
        }
        assert!(seen.len() > 50, "{}", seen.len());
    }

    /// The read of `server.toml` holds the rules of transfers, `zones.transfer.allow`, with the
    /// bounds of their check. The body of `PATCH /api/server` holds the rules by the name of their
    /// list, with the limit of the list, and not the table that holds it, which a body does not
    /// send by its own name.
    #[test]
    fn the_schema_holds_the_rules_of_transfers_and_the_patch_body_holds_their_list() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        let patch = schemas["ServerPatch"]["properties"].as_object().unwrap();
        assert!(!patch.contains_key("zones.transfer"), "{patch:?}");
        let rules = &patch["zones.transfer.allow"];
        assert_eq!(rules["maxItems"], 16, "{rules}");
        assert_eq!(
            rules["items"],
            serde_json::json!({"$ref": "#/components/schemas/TransferAllow"})
        );
        // The control: the read holds the table, and the table its rules.
        let zones = schemas["ZoneDefaults"]["properties"].as_object().unwrap();
        assert!(zones.contains_key("transfer"), "{zones:?}");
        let allow = &schemas["ZoneTransfer"]["properties"]["allow"];
        assert_eq!(allow["maxItems"], 16, "{allow}");
        let from = &schemas["TransferAllow"]["properties"]["from"];
        assert_eq!(from["minItems"], 1, "{from}");
        assert_eq!(from["maxItems"], 64, "{from}");
        let key = &schemas["TransferAllow"]["properties"]["key"];
        assert_eq!(key["minItems"], 1, "{key}");
        assert_eq!(key["maxItems"], 8, "{key}");
        let pins = &schemas["TransferAllow"]["properties"]["client_certificate"];
        assert_eq!(pins["minItems"], 1, "{pins}");
        assert_eq!(pins["maxItems"], 8, "{pins}");
        let encrypted = &schemas["TransferAllow"]["properties"]["encrypted"];
        assert_eq!(encrypted["default"], false, "{encrypted}");
        // A rule names `from`, `key`, `client_certificate`, or more than one, so none is required
        // alone.
        assert!(
            schemas["TransferAllow"]["required"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{}",
            schemas["TransferAllow"]
        );
        // The row of a rule holds `encrypted` always, and each condition where the rule names it.
        let row = &schemas["TransferRuleRow"];
        assert_eq!(row["required"], serde_json::json!(["encrypted"]), "{row}");
        assert!(row["properties"]["key"].is_object(), "{row}");
        assert!(row["properties"]["client_certificate"].is_object(), "{row}");
        assert!(row["properties"]["encrypted"].is_object(), "{row}");
    }

    /// The socket is served, answers, and carries the mode that keeps it to the
    /// owner and the service group.
    #[tokio::test]
    async fn the_socket_is_served_at_0660() {
        let (dir, state, _manager, _token) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);

        let task = tokio::spawn(async move { serve(&runtime_dir, state).await });
        for _ in 0..200 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, SOCKET_MODE, "the socket is readable by other users");
        }

        // It answers, which is what says the router is behind the socket rather
        // than only a file with the right mode on it. The request is written by
        // hand because a client is a dependency this crate does not otherwise
        // need, and `Connection: close` is what ends the read.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        stream
            .write_all(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();

        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(answer.contains(r#""live":true"#), "{answer}");

        task.abort();
    }

    /// A request of `path` on a connection of a client of HTTP/1.1.
    fn asked(path: &str) -> hyper::Request<axum::body::Body> {
        hyper::Request::builder()
            .uri(path)
            .header("host", "localhost")
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// A client of HTTP/1.1 on the socket at `path`, and the task of its connection.
    async fn client_of(
        path: &std::path::Path,
    ) -> (
        hyper::client::conn::http1::SendRequest<axum::body::Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let stream = tokio::net::UnixStream::connect(path).await.unwrap();
        let (sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        (sender, tokio::spawn(connection))
    }

    /// A body that a client of the socket does not take within its deadline loses its bytes at the
    /// deadline and not before, and its connection closes within the shutdown bound. The body is 8
    /// MiB, far past what a Unix socket holds in its buffers (on Linux the send buffer of the
    /// server bounds it), and the client reads no byte, so the server is held back. The rest of the
    /// body does not read. Another connection answers while the first is held, and after it closed.
    /// Break: no wait on the watch in the task of a socket connection, and the bytes stay alive.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_page_not_taken_in_time_ends_its_socket_connection() {
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
        const AT_MOST: std::time::Duration = std::time::Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let stall = testing::Stall::new(DEADLINE);
        let task = tokio::spawn(serve_app_on(
            listener,
            stall.router(),
            None,
            SocketBounds::SERVER,
        ));

        let (mut stalled, connection) = client_of(&path).await;
        let sent = tokio::time::Instant::now();
        let answer = stalled.send_request(asked("/page")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let page = stall.page();
        tokio::time::sleep(DEADLINE / 10).await;
        assert!(
            page.strong_count() > 0,
            "the page went out before its deadline, so the test holds nothing back"
        );

        let (mut other, _other) = client_of(&path).await;
        let ok = other.send_request(asked("/ok")).await.unwrap();
        assert_eq!(
            ok.status(),
            hyper::StatusCode::OK,
            "a second connection answers"
        );

        assert!(
            testing::within(AT_MOST, || page.strong_count() == 0).await,
            "the page is alive past its deadline"
        );
        let dropped = sent.elapsed();
        assert!(dropped >= DEADLINE, "the bytes went after {dropped:?}");
        assert!(
            dropped < DEADLINE + tcp::SHUTDOWN_BOUND,
            "the bytes went at the close, not at the deadline: {dropped:?}"
        );
        // The rest of the body does not read: the bytes are gone, and then the connection.
        let read = tokio::time::timeout(
            AT_MOST,
            http_body_util::BodyExt::collect(answer.into_body()),
        )
        .await;
        assert!(
            matches!(read, Ok(Err(_))),
            "the body of the stalled page read whole, or did not end"
        );
        let ended = tokio::time::timeout(AT_MOST, connection).await;
        assert!(
            matches!(ended, Ok(Ok(_))),
            "the stalled connection did not end, or its task failed: {ended:?}"
        );

        let (mut after, _after) = client_of(&path).await;
        let ok = after.send_request(asked("/ok")).await.unwrap();
        assert_eq!(
            ok.status(),
            hyper::StatusCode::OK,
            "the socket answers after the close"
        );
        task.abort();
    }

    /// The control: a page that the client reads whole leaves its connection
    /// open past the deadline, and the next request on the same connection answers. Break: a close
    /// at the deadline whether or not the body went out.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_page_taken_in_time_keeps_its_socket_connection() {
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
        const AT_MOST: std::time::Duration = std::time::Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taken.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let stall = testing::Stall::new(DEADLINE);
        let task = tokio::spawn(serve_app_on(
            listener,
            stall.router(),
            None,
            SocketBounds::SERVER,
        ));
        let (mut client, connection) = client_of(&path).await;
        let answer = tokio::time::timeout(AT_MOST, client.send_request(asked("/page")))
            .await
            .unwrap()
            .unwrap();
        let read = tokio::time::timeout(
            AT_MOST,
            http_body_util::BodyExt::collect(answer.into_body()),
        )
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
        assert_eq!(read.len(), testing::Stall::PAGE);
        assert_eq!(
            stall.page().strong_count(),
            0,
            "the bytes outlived the body"
        );
        tokio::time::sleep(DEADLINE + DEADLINE / 2).await;
        assert!(
            !connection.is_finished(),
            "the connection closed at the deadline"
        );
        let ok = tokio::time::timeout(AT_MOST, client.send_request(asked("/ok")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ok.status(), hyper::StatusCode::OK);
        task.abort();
    }

    /// The bounds of the socket of the server: 20 seconds for a leased body and 10 for the close.
    /// Break: another number in either.
    #[test]
    fn the_bounds_of_the_socket_are_those_of_the_server() {
        let bounds = SocketBounds::SERVER;
        assert_eq!(bounds.leased, std::time::Duration::from_secs(20));
        assert_eq!(bounds.shutdown, std::time::Duration::from_secs(10));
    }

    /// A leased page of the log on the socket, through the registration that the routes of the
    /// log use, for three clients at once: one reads nothing, one reads a part, and one goes away.
    /// A page of 1,000 long rows does not fit the buffers of the socket, so hyper and the socket
    /// hold its last bytes. The lease of the client that went away comes back at once. The two
    /// others hold theirs up to the leased deadline, and give it back by the shutdown bound from
    /// it, with one second of slack. The two bounds are short here: 8 seconds and 2. Breaks:
    /// register a leased body with the 30 seconds of a whole body, and the leases come back late.
    /// No wait on the watch in the task of a socket connection, and they never come back. A
    /// connection that ends with an error waits for the watch before its task ends, and the lease of
    /// the client that went away comes back with the deadline.
    #[cfg(all(unix, debug_assertions))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_leased_page_on_the_socket_gives_its_lease_back_by_its_bound() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);
        let slack = std::time::Duration::from_secs(1);
        let bounds = SocketBounds {
            leased: std::time::Duration::from_secs(8),
            shutdown: std::time::Duration::from_secs(2),
        };
        let (_log, running) = testing::filled_log().await;
        let leases = || query_log::testing::leases(&running.store).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leased.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let app = testing::leased_router_as_served(running.store.clone());
        let task = tokio::spawn(serve_app_on(listener, app, None, bounds));
        let ask: &[u8] = b"GET /leased HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut silent = tokio::net::UnixStream::connect(&path).await.unwrap();
        let mut partial = tokio::net::UnixStream::connect(&path).await.unwrap();
        let mut leaving = tokio::net::UnixStream::connect(&path).await.unwrap();
        let sent = tokio::time::Instant::now();
        for stream in [&mut silent, &mut partial, &mut leaving] {
            stream.write_all(ask).await.unwrap();
        }
        let mut part = vec![0; 4096];
        partial.read_exact(&mut part).await.unwrap();
        leaving.read_exact(&mut part).await.unwrap();
        assert!(
            testing::within(AT_MOST, || leases() == 3).await,
            "each page holds the lease of its read: {}",
            leases()
        );
        drop(leaving);
        assert!(
            testing::within(AT_MOST, || leases() == 2).await,
            "the page of the client that went away kept its lease"
        );
        // Else its lease can have come back with the deadline of its page.
        let back = sent.elapsed();
        assert!(
            back < bounds.leased - slack,
            "the lease of the client that went away came back after {back:?}"
        );
        tokio::time::sleep_until(sent + bounds.leased - slack).await;
        assert_eq!(leases(), 2, "a lease went before the deadline");
        assert!(
            testing::within(bounds.shutdown + 3 * slack, || leases() == 0).await,
            "a lease is out past its bound"
        );
        let given = sent.elapsed();
        assert!(given >= bounds.leased, "the leases went after {given:?}");
        assert!(
            given <= bounds.leased + bounds.shutdown + slack,
            "the leases went past their bound: {given:?}"
        );
        drop((silent, partial));
        task.abort();
    }

    /// The accept loop admits the uid that owns the socket and nobody else: a read of
    /// `/api/blocking` with no credential over a real connection answers 200 where this process
    /// owns the socket, and 401 where another uid does. Root is the one uid that both admit, so a
    /// test that runs as root reads 200 from both.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_accept_loop_admits_the_owner_alone_to_the_blocking_read() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (dir, state, _manager, _token) = testing::served();
        let me = owner_of(dir.path()).unwrap();
        let mut answers = Vec::new();
        for (at, owner) in [me, me.wrapping_add(1)].into_iter().enumerate() {
            let path = dir.path().join(format!("owner-{at}.sock"));
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let task = tokio::spawn(serve_on(listener, state.clone(), Some(owner)));
            let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            stream
                .write_all(
                    b"GET /api/blocking HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            task.abort();
            answers.push(answer);
        }
        assert!(answers[0].starts_with("HTTP/1.1 200 OK"), "{}", answers[0]);
        // Root is trusted whoever owns the socket, so a test that runs as root reads 200 twice.
        let refused = if me == 0 {
            "HTTP/1.1 200 OK"
        } else {
            "HTTP/1.1 401 Unauthorized"
        };
        assert!(answers[1].starts_with(refused), "{}", answers[1]);
    }

    /// A second server on one socket is refused, because the first is answering
    /// on it. This is the check that the stale-socket cleanup cannot defeat.
    #[tokio::test]
    async fn a_socket_that_is_answering_is_not_taken_over() {
        let (dir, state, _manager, _token) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);

        let first = {
            let runtime_dir = runtime_dir.clone();
            let state = state.clone();
            tokio::spawn(async move { serve(&runtime_dir, state).await })
        };
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&path).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let error = serve(&runtime_dir, state)
            .await
            .expect_err("two servers took one socket");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        first.abort();
    }

    /// A socket left by a process that died is a name, not a service, and the
    /// next start takes it over rather than refusing until somebody deletes it.
    #[tokio::test]
    async fn a_socket_nobody_is_answering_on_is_taken_over() {
        let (dir, state, _manager, _token) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);
        // A real socket with nobody behind it, which is what a process that died
        // leaves: dropping the listener does not remove the name. A regular file
        // would pass this test without proving anything about a socket.
        drop(tokio::net::UnixListener::bind(&path).unwrap());
        assert!(tokio::net::UnixStream::connect(&path).await.is_err());

        let task = tokio::spawn(async move { serve(&runtime_dir, state).await });
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&path).await.is_ok() {
                task.abort();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        task.abort();
        panic!("the stale socket was never taken over");
    }
}
