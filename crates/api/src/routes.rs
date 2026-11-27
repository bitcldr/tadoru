//! The routes, grouped the way the configuration is grouped.
//!
//! One endpoint returning every setting is easy to write and bad to use: a client
//! that wants to change one thing sends back everything, including the parts it
//! did not understand, and those are the ones that get lost. So the resources
//! follow the files.
//!
//! Two ways to change one: `PATCH` with JSON changes the settings it names and
//! leaves the file's comments and layout alone, and `PUT` with the file's text
//! replaces the whole thing. There is no `PUT` of a JSON object, and that is
//! deliberate: writing every setting out actively would stop an upgrade's improved
//! default from ever reaching anybody.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use config::{Command, CommandError, Payload};
use serde::Serialize;
use tadoru_core::{Revision, Role, UnixMillis, UnixSeconds};

use crate::guard::{Charge, TheGuardAnswers};
use crate::list_upload::read::ListFileIsBinary;
use crate::list_upload::route::RefusalsAreEither;
use crate::problem::Problem;
use crate::setting_rules::SettingRules;
use crate::settings_file::SettingsFile;
use crate::{ApiState, WRITE_TIMEOUT, auth, setup as setup_token};

#[path = "routes/blocking_sources.rs"]
mod blocking_sources;
#[path = "routes/blocking_state.rs"]
mod blocking_state;
#[path = "routes/health.rs"]
mod health;
#[path = "routes/login.rs"]
mod login;
#[path = "routes/query_cursor.rs"]
mod query_cursor;
#[path = "routes/query_filter.rs"]
mod query_filter;
#[path = "routes/query_path.rs"]
mod query_path;
#[path = "routes/stats.rs"]
mod stats;
#[path = "routes/vocabulary.rs"]
mod vocabulary;
#[path = "routes/zones.rs"]
mod zones;
use login::{ABSENT_VERIFIER, Changed, busy_hashing, failed_login, waiting_to_hash};
use zones::AddZones;

pub use blocking_sources::{
    Accepting, LastAttempt, Serving, SourceCounts, SourceReport, UnreachedKind, UnreadCounts,
};
pub(crate) use blocking_sources::{Sees, last_attempt_of, report_of};
pub use blocking_state::{BlockingState, SetBlockingState};
pub use health::{
    AnchorsHealth, BlockingHealth, CertificateFingerprints, CertificateHealth, ClockHealth,
    DiscoveryAnswered, DiscoveryCertificate, DiscoveryHealth, DiscoveryUpgrade, DnssecHealth,
    EmptySource, Failure, Health, Liveness, NegativeTrustAnchorHealth, PendingKeyHealth,
    QueryLogHealth, SecretHealth, SecretHealthReason, SecretName, ZoneHealth, ZoneHealthState,
    ZoneState,
};
pub use query_cursor::{QueryOrder, QuerySort};
pub use query_filter::{QueryPolicy, QuerySource};
pub use query_path::{QueryPath, QueryStep, QueryStepProtocol, QueryStepPurpose};
pub use stats::{
    BlockedRank, Hour, HourTransports, Hours, Kept, Latency, LatencyBand, LatencyOf,
    MAX_HOURLY_HOURS, MAX_RANKED, Rank, TopBlocked, TopBlockedOf, TopKind, TopList, TopOf,
};
use stats::{hourly, latency, top, top_blocked};
pub use vocabulary::{
    AccountRole, AttemptState, BlockedMode, BlockingSwitch, CertificateHealthState,
    ClockHealthState, DiscoveryUpgradeKind, GroupSources, NegativeTrustAnchorState, PrivateRelay,
    QueryBlockOrigin, QueryColumn, QueryKind, RevisionOrigin, RevisionState, SourceAction,
    SourceReportState,
};

/// Every route under `/api`.
pub fn router() -> Router<ApiState> {
    let router = Router::new()
        .route("/health", get(health::health))
        .route("/info", get(crate::info::read))
        .route("/openapi.json", get(openapi))
        .route(
            "/server",
            get(read_server).patch(patch_server).put(replace_server),
        )
        .route("/node", get(read_node).patch(patch_node).put(replace_node))
        .route(
            "/blocking",
            get(read_blocking)
                .patch(patch_blocking)
                .put(replace_blocking),
        )
        .route("/server/check", post(crate::dry_run::check_server))
        .route("/node/check", post(crate::dry_run::check_node))
        .route("/node/secrets", get(crate::node_secrets::read_node_secrets))
        .route(
            "/node/secrets/{name}",
            put(crate::node_secrets::write_node_secret)
                .delete(crate::node_secrets::clear_node_secret),
        )
        .route("/blocking/check", post(crate::dry_run::check_blocking))
        .route("/clients/check", post(crate::dry_run::check_clients))
        .route("/revisions", get(revisions))
        .route("/revisions/{revision}/rollback", post(rollback))
        .route(
            "/revisions/{revision}/difference",
            get(crate::difference::difference),
        )
        .route("/accounts", get(read_accounts).post(create_account))
        .route(
            "/accounts/{account}",
            axum::routing::patch(patch_account).delete(delete_account),
        )
        .route(
            "/accounts/{account}/password",
            axum::routing::put(set_password),
        )
        .route("/accounts/history", get(account_history))
        .route("/setup", get(setup_state).post(setup))
        .route("/session", get(read_session).post(log_in).delete(log_out))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{token}", axum::routing::delete(revoke_token))
        .route(
            "/clients",
            get(clients).patch(patch_clients).put(replace_clients),
        )
        .route("/queries", get(queries))
        .route("/queries/redact", post(redact))
        .route("/blocking/catalog", get(crate::catalog::read_catalog))
        .route(
            "/forwarders/catalog",
            get(crate::forwarder_catalog::read_forwarder_catalog),
        )
        .route("/blocking/sources", get(blocking_sources::blocking_sources))
        .route(
            "/blocking/sources/{id}/refresh",
            post(blocking_sources::refresh_blocklist_source),
        )
        .route(
            "/blocking/sources/{id}/accept",
            post(blocking_sources::accept_blocklist_source),
        )
        // One list file, which no other route of the blocking takes.
        .route(
            "/blocking/sources/{id}/list",
            put(crate::list_upload::route::upload)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::list_upload::route::UPLOAD_BODY,
                ))
                .get(crate::list_upload::read::read_list_file)
                .delete(crate::list_upload::delete::delete_list_file),
        )
        .route(
            "/blocking/refresh",
            post(crate::blocking_refresh::refresh_all),
        )
        .route(
            "/blocking/state",
            get(blocking_state::blocking_state).put(blocking_state::set_blocking_state),
        )
        .route("/stats/hourly", get(hourly))
        .route("/stats/top", get(top))
        .route("/stats/top-blocked", get(top_blocked))
        .route("/stats/latency", get(latency))
        .route("/logs", get(crate::logs::route::logs))
        .route("/blocking/search", get(crate::search::search))
        // The import and the export of the operator's own entries.
        .route("/blocking/import", post(crate::list_import::import_entries))
        .route(
            "/blocking/export",
            get(crate::list_import::export::export_entries),
        )
        .route("/cache", get(crate::cache::browse))
        .route("/cache/flush", post(crate::cache::flush))
        .route("/dns-client", post(crate::dns_client::route::ask_server));
    let router =
        zones::mount(router).route("/zone-clock/resume", post(crate::zone_clock_resume::resume));
    // A probe that answers the door of its request, so a test of the real router can see it.
    #[cfg(test)]
    let router = router.route("/door", get(tests::the_door));
    router
}

/// The paths outside `/api/zones`.
const OTHER_PATHS: &[&str] = &[
    "/api/health",
    "/api/info",
    "/api/openapi.json",
    "/api/server",
    "/api/node",
    "/api/server/check",
    "/api/node/check",
    "/api/node/secrets",
    "/api/node/secrets/{name}",
    "/api/blocking",
    "/api/blocking/check",
    "/api/accounts",
    "/api/accounts/{account}",
    "/api/accounts/{account}/password",
    "/api/accounts/history",
    "/api/revisions",
    "/api/revisions/{revision}/rollback",
    "/api/revisions/{revision}/difference",
    "/api/setup",
    "/api/session",
    "/api/tokens",
    "/api/tokens/{token}",
    "/api/clients",
    "/api/clients/check",
    "/api/queries",
    "/api/queries/redact",
    "/api/stats/hourly",
    "/api/stats/top",
    "/api/stats/top-blocked",
    "/api/stats/latency",
    "/api/logs",
    "/api/blocking/catalog",
    "/api/forwarders/catalog",
    "/api/blocking/sources",
    "/api/blocking/sources/{id}/refresh",
    "/api/blocking/sources/{id}/accept",
    "/api/blocking/sources/{id}/list",
    "/api/blocking/refresh",
    "/api/blocking/state",
    "/api/blocking/search",
    "/api/blocking/import",
    "/api/blocking/export",
    "/api/cache",
    "/api/cache/flush",
    "/api/dns-client",
    "/api/zone-clock/resume",
];

/// What the paths are, for the test that asserts the schema covers them.
pub const PATHS: &[&str] = &ALL_PATHS;

const ALL_PATHS: [&str; OTHER_PATHS.len() + zones::PATHS.len()] = joined(OTHER_PATHS, zones::PATHS);

/// The two lists in one array, in order.
const fn joined<const N: usize>(
    first: &[&'static str],
    second: &[&'static str],
) -> [&'static str; N] {
    let mut all = [""; N];
    let mut at = 0;
    while at < first.len() {
        all[at] = first[at];
        at += 1;
    }
    let mut next = 0;
    while next < second.len() {
        all[at + next] = second[next];
        next += 1;
    }
    all
}

/// A read, with the revision it answered from and the record of that revision as its entity tag.
///
/// This is where a client gets the value it sends back in `If-Match`. Reading it
/// from somewhere else, such as a second call to `/health`, races with whatever
/// else is changing the configuration. Found by review.
///
/// Only a read whose body is the configuration carries it: the settings and the text of a file,
/// the clients, and one zone. A read of state that moves with no new revision, such as
/// `/health`, carries none, because a strong tag says that the bytes are the same. Where the
/// record of the revision does not read, the answer carries no tag, and the log says why, once
/// for each revision.
pub(crate) async fn tagged(
    state: &ApiState,
    revision: u64,
    body: impl IntoResponse,
) -> axum::response::Response {
    match crate::entity_tag::tag_of(state, revision).await {
        Some(tag) => ([(header::ETAG, crate::entity_tag::header(&tag))], body).into_response(),
        None => body.into_response(),
    }
}

/// The OpenAPI document for this API.
///
/// Open: no credentials, because it is documentation.
#[utoipa::path(
    get,
    path = "/api/openapi.json",
    tag = "health",
    security(),
    responses((
        status = 200,
        body = serde_json::Value,
        content_type = "application/json",
        description = "The OpenAPI document, as OpenAPI 3.1",
    )),
)]
async fn openapi() -> impl IntoResponse {
    use utoipa::OpenApi as _;

    (
        [(header::CONTENT_TYPE, "application/json")],
        crate::routes::ApiDoc::openapi()
            .to_json()
            .unwrap_or_else(|_| String::from("{}")),
    )
}

/// Whether this caller asked for the file's own text rather than its settings.
///
/// `Accept: text/plain`, and nothing cleverer. A reader that wants the settings gets
/// JSON, and one that means to edit the file wants the bytes it would send back to
/// `PUT`: the comments, the order, and the parts a JSON object does not carry.
///
/// The command line is the caller this exists for. `tadoru config edit` against a
/// running server has to start from what is running, and the generation is where that
/// lives.
fn wants_text(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/plain"))
}

/// One configuration file, as the text of the generation that is running.
///
/// From the generation and not from the config root. The config root is an editable
/// checkout, so it can hold an edit nobody adopted; the generation is what the server
/// runs.
///
/// The one file, read alone and held to the manifest recorded for the revision
/// (`ConfigManager::file_of`). Reading the whole generation for it held up to
/// `MAX_TOTAL_BYTES` for each request, and served a damaged file as if it were what
/// runs. Review found the first.
///
/// A generation without `blocking.toml` or `clients.toml` answers empty text, because an absent
/// file of either name is the empty file. So `tadoru config edit` starts from it, with the tag to
/// send back. Every other file keeps the 404, and a file that does not read keeps the 500.
///
/// The text and the tag are of one revision: the number is read once, and [`file_text_at`] uses it
/// for both.
pub(crate) async fn file_text(state: &ApiState, file: SettingsFile) -> axum::response::Response {
    file_text_at(state, file, state.live.snapshot().revision).await
}

/// [`file_text`] of `revision`, which the text and the tag both name.
pub(crate) async fn file_text_at(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> axum::response::Response {
    match running_bytes(state, file, revision).await {
        // The same entity tag a JSON read carries, so a caller that edits this text can
        // send it back as `If-Match` and have the write refused when the revision moved.
        Ok(contents) => {
            tagged(
                state,
                revision,
                (
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    text_of(contents),
                ),
            )
            .await
        }
        Err(problem) => problem,
    }
}

/// The bytes of a file of the running configuration as text.
///
/// Lossy, as every text read here is: a byte that is not UTF-8 reads as U+FFFD rather than
/// failing the read. A generation holds a file that was checked as TOML, which is UTF-8, and
/// [`running_bytes`] holds it to its record, so such a byte is damage that the record already
/// refuses. The text then shows what is there.
fn text_of(contents: Vec<u8>) -> String {
    match String::from_utf8(contents) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// `file` in the generation of `revision`, read alone and held to what was recorded for it, or the
/// answer that says why it cannot be read.
///
/// An absent `blocking.toml` or `clients.toml` in a generation that is there is the empty file.
/// Every other absent file is 404, and a file that does not read is a 500 with the way out.
///
/// The read of the file and of its record is blocking work, so it runs on a blocking thread and
/// does not hold a worker of the runtime.
pub(crate) async fn running_bytes(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || running_bytes_of(&config, file, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`running_bytes`] on the thread that calls it.
pub(crate) fn running_bytes_of(
    config: &config::ConfigManager,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let name = file.path();
    let read = match config.file_of(revision, std::path::Path::new(name)) {
        // An absent file is empty only in a generation that is there. Without its directory, the
        // file is gone with the rest of the revision, and that is damage. Review found the empty
        // answer hiding it.
        Ok(None) if file.optional() => {
            let directory = config.generations().directory(revision);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.is_dir() => Ok(Some(Vec::new())),
                Ok(_) => Err(String::from(": its generation is not a directory.")),
                Err(_) => Err(String::from(": its generation is gone.")),
            }
        }
        Ok(read) => Ok(read),
        Err(error) => {
            // The summary of the error goes to the log, which the console shows, and the answer
            // names the file and the way out, and no path of the state root, which is not the
            // caller's to know. Review found the path in the answer and no way out.
            tracing::error!(
                target: "api::routes",
                error = %error.logged(),
                file = name,
                revision,
                "a running file could not be read"
            );
            Err(match &error {
                config::CommandError::Invalid(invalid) => format!(": {}.", invalid.problem),
                _ => String::from(": could not be read."),
            })
        }
    };
    match read {
        Ok(Some(contents)) => Ok(contents),
        Ok(None) => {
            Err(Problem::not_found(format!("revision {revision} has no {name}")).into_response())
        }
        Err(problem) => Err(unreadable(name, revision, &problem)),
    }
}

/// The 500 of a running file that cannot be read: the file, the revision, what is wrong with it,
/// and the way out. No path of the state root, which is not the caller's to know.
fn unreadable(name: &str, revision: u64, problem: &str) -> axum::response::Response {
    Problem::storage(
        "The configuration could not be read",
        format!(
            "{name} of revision {revision}{problem} Roll back to a revision that verifies, or \
             restore from a backup"
        ),
    )
    .into_response()
}

/// `clients.toml` of `revision` as the file wrote it, or the 500 that says it cannot be read.
///
/// An absent file is the empty file, with no key. A file that does not read as `raw::Clients` is
/// damage, as one that does not match its record is: the generation was checked as that type.
///
/// The read and the parse run on a blocking thread, as the read of [`running_bytes`] does.
pub(crate) async fn clients_file_at(
    state: &ApiState,
    revision: u64,
) -> Result<config::raw::Clients, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || clients_file_on(&config, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`clients_file_at`] on the thread that calls it.
pub(crate) fn clients_file_on(
    config: &config::ConfigManager,
    revision: u64,
) -> Result<config::raw::Clients, axum::response::Response> {
    let contents = running_bytes_of(config, SettingsFile::Clients, revision)?;
    clients_file_of(&contents).map_err(|error| {
        tracing::error!(target: "api::routes", %error, file = config::clients::FILE, revision, "a running file does not read");
        unreadable(
            config::clients::FILE,
            revision,
            ": does not read as the file it was checked as.",
        )
    })
}

/// The bytes of `clients.toml` as its raw type. Strict UTF-8, unlike [`text_of`], because a value
/// with a replacement character in it is not what the file says.
fn clients_file_of(contents: &[u8]) -> Result<config::raw::Clients, String> {
    let text = std::str::from_utf8(contents).map_err(|error| error.to_string())?;
    // Its line alone, as a log line shows it: the message of the parser can quote a value of the
    // file.
    toml::from_str(text).map_err(|error| file_io::toml_line::unread_at(text, &error))
}

/// How this server resolves.
///
/// Two answers, and `Accept` picks one. The settings as JSON is what a dashboard reads.
/// The file's own text is what an editor needs. `PUT` takes the text, and a JSON object
/// carries no comments.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/server",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Server,
            description = "The resolver settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"forwarders": ["1.1.1.1", "9.9.9.9"], "resolution_deadline_ms": 3000, "upstream_timeout_ms": 2000, "max_retries": 2, "latency_alpha": 20, "cache_bytes": 67108864, "minimum_ttl": 0, "maximum_ttl": 86400, "failure_ttl": 60, "rebind_protection": true, "rebind_allow": ["nas.example.com"], "rebind_inside": ["2001:db8:1234::/56"], "rebind_nat64": ["64:ff9b::/96"], "local_zones": true, "store_names": true, "store_clients": true, "retention_days": 30, "forward": []}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    // From the snapshot, so this answers what the server is using rather than what
    // is on disk. The two differ for the moment between a write and its
    // activation, which is exactly when somebody is watching.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Server).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Server::from(&snapshot.server)),
    )
    .await
}

/// What this machine does.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/node",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Node,
            description = "The node settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"listen": ["127.0.0.1:5300"], "metrics_listen": "127.0.0.1:9153", "api_listen": [], "udp_workers": 0, "allow_recursion": ["127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7"]}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Node).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Node::from(&snapshot.node)),
    )
    .await
}

/// What this server blocks: `blocking.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. A generation without the file
/// runs every default, so the JSON is the defaults and the text is empty.
///
/// Role: any role. On the socket, the server's own uid or root needs no credential.
#[utoipa::path(
    get,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Blocking,
            description = "The blocking settings and lists that are running. Every setting is present in an answer, with `null` where no one value applies: the addresses of the `address` mode, and the numbers that each source takes from the gate. The `action` of a source is `allow` for a source that allows, and `null` for one that blocks, so a source written back keeps no key that an older build refuses. `enabled` is `true` or `false`, and a whole read sent back with `PATCH` writes it, so a build older than the key refuses the file. An allow source takes no `exceptions`, so its `exceptions` is `null`. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `blocking.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"enabled": true, "refresh_hours": 24, "min_refresh_minutes": 60, "mode": "zero", "block_v4": null, "block_v6": null, "answer_ttl_seconds": 2, "block_report": true, "cname_blocking": true, "canary": true, "private_relay": "allow", "bypass": [], "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null, "source": [{"id": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "path": null, "action": null, "subtree": true, "exceptions": "source", "format": "auto", "refresh_hours": null, "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null}], "block": [{"name": "ads.example.com", "note": "the banner of the news site"}], "allow": [], "regex": []}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    // One snapshot, so the JSON, the text and the tag all name its revision. The JSON is the
    // checked value that runs, so a copy of the file that is damaged on disk fails the text alone,
    // as for `/api/server`.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Blocking, snapshot.revision).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Blocking::from(&snapshot.blocking)),
    )
    .await
}

/// Change the settings and the lists of `blocking.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::BlockingPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A list of tables, `source`, `block`, `allow` or `regex`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused. A server that has no `blocking.toml` gets one with the first change that writes into it, and a change that leaves it empty adds none and spends no revision. A whole read sent back writes every setting it holds into the file, so send the settings that change alone",
        example = json!({"mode": "nxdomain", "block": [{"name": "ads.example.com", "note": "the banner of the news site"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:3e5a91c07bd24f68a1c9e0d2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting or a list the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/node`.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone, and reads no state. Whether the
    // generation holds the file is the applier's to decide, under its lock.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `blocking.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. A server that has no `blocking.toml` gets one, and an empty body writes an empty file, so every setting is at its default and every list is empty",
        example = "# what this house blocks\nmode = \"nxdomain\"\n\n[[block]]\nname = \"ads.example.com\"\nnote = \"the banner\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9d04e7b3c15a28f6e0b1c4a7"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/server`. Whether the generation holds the
    // file is the applier's to decide, under its lock.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        keep,
    )
    .await
}

/// Who has an account, and what each of them is allowed to do.
///
/// Role: `admin`, because who exists is not part of what a reader reads.
#[utoipa::path(
    get,
    path = "/api/accounts",
    tag = "accounts",
    responses(
        (status = 200, body = Vec<AccountRow>, description = "The accounts, by name", example = json!([{"id": "b470dfe3a6d01b92", "name": "alice", "role": "admin", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137404}, {"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": false, "created_at": 1789137404, "updated_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn read_accounts(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Never a verifier. The rows carry who exists and what they may do, and nothing
    // that proves an identity: no endpoint reads a verifier out.
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    match auth::read(&state, |store| store.accounts()).await {
        Ok(Ok(accounts)) => {
            Json(accounts.iter().map(AccountRow::from).collect::<Vec<_>>()).into_response()
        }
        Ok(Err(error)) => Problem::storage("The accounts could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make an account.
///
/// Role: `admin`.
#[utoipa::path(
    post,
    path = "/api/accounts",
    tag = "accounts",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewAccount, example = json!({"name": "bob", "role": "operator", "display": "Bob Smith"})),
    responses(
        (status = 201, body = AccountRow, description = "The account now exists, and has no password", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": false, "created_at": 1789137404, "updated_at": 1789137404})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "That name is taken"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role the server cannot use"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn create_account(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Optional, so the caller is authenticated before the body is read. A stranger
    // told that their content type is wrong has learned that the endpoint exists and
    // that nothing checked who they are first.
    body: axum::body::Bytes,
) -> axum::response::Response {
    // Changing who exists is more than changing a setting, so it takes the role that
    // says so. An operator can point this server somewhere else; only an
    // administrator can decide who is allowed to.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }
    // Read after the caller is known, and refused with a problem document that says
    // which part of the body is wrong. It used to be an optional extractor, so every
    // reason read as "this needs a JSON body". Found by review.
    let asked: NewAccount = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let name = asked.name.trim().to_string();
    if let Err(error) = tadoru_core::check_name(&name) {
        return Problem::invalid_account(error.to_string()).into_response();
    }
    let Some(role) = Role::from_label(&asked.role) else {
        return Problem::invalid_account(format!(
            "{:?} is not a role. It is one of {}",
            asked.role,
            Role::labels()
        ))
        .into_response();
    };
    if let Some(display) = asked.display.as_deref()
        && let Err(error) = tadoru_core::check_display(display)
    {
        return Problem::invalid_account(error.to_string()).into_response();
    }

    let now = UnixSeconds::new(now_seconds());
    // Off the request thread, like every write to this store. A write takes the
    // database's write lock and waits for another writer up to
    // `state::open::BUSY_TIMEOUT`, and the command line is a second writer now.
    // A wait that long on a worker thread is a worker thread nobody else can
    // use. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let made = {
        let name = name.clone();
        let display = asked.display.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            auth.create_account(&name, role, display.as_deref(), None, &by, now)
        })
        .await
    };
    match made {
        Ok(Ok(account)) => {
            tracing::info!(target: "api::routes", by = %caller.name, user = %name, role = %role.label(), "an account was made");
            (StatusCode::CREATED, Json(AccountRow::from(&account))).into_response()
        }
        // A name another account holds arrives as a refusal from the store, which
        // `Problem::store` answers as a conflict. This used to match on the text of the
        // SQLite error here, and that branch is unreachable now. Found by review.
        Ok(Err(error)) => Problem::store("The account could not be made", &error).into_response(),
        Err(error) => Problem::storage(
            "The account could not be made",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// Change an account's role, its name, or the name shown for it.
///
/// Role: `admin`.
#[utoipa::path(
    patch,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = ChangeAccount, example = json!({"role": "viewer", "display": "Bob"})),
    responses(
        (status = 200, body = AccountRow, description = "The account as it is now", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "viewer", "display": "Bob", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137416})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The new name is taken, or this is the last administrator"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role the server cannot use"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn patch_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }
    let asked: ChangeAccount = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    // Every field checked before anything is written, and then one call that writes
    // all of them. A field at a time left a `PATCH` half applied when a later field
    // was refused. Found by review.
    let mut change = state::Change::default();
    if let Some(label) = &asked.role {
        let Some(role) = Role::from_label(label) else {
            return Problem::invalid_account(format!(
                "{label:?} is not a role. It is one of {}",
                Role::labels()
            ))
            .into_response();
        };
        change.role = Some(role);
    }
    if let Some(display) = &asked.display {
        if let Err(error) = tadoru_core::check_display(display) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.display = Some((!display.is_empty()).then(|| display.clone()));
    }
    if let Some(renamed) = &asked.name {
        let renamed = renamed.trim();
        if let Err(error) = tadoru_core::check_name(renamed) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.name = Some(renamed.to_string());
    }

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    let now = UnixSeconds::new(now_seconds());
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let changed = {
        let id = account.id.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let changed = auth.change_account(&id, &change, &by, now);
            if matches!(changed, Ok(state::Changed::Applied(_))) {
                settle_setup_token(&root, &auth);
            }
            changed
        })
        .await
    };
    match changed {
        // The account the store read inside the transaction that changed it, rather
        // than a second read afterwards. The second read answered 404 for a change
        // that had happened, whenever somebody removed the account in between, and it
        // could answer with another request's state. Found by review.
        Ok(Ok(state::Changed::Applied(changed))) => {
            tracing::info!(target: "api::routes", by = %caller.name, user = %changed.name, "an account changed");
            Json(AccountRow::from(&changed)).into_response()
        }
        Ok(Ok(state::Changed::Missing)) => no_such_account(&account.name).into_response(),
        Ok(Ok(state::Changed::LastAdministrator)) => {
            last_administrator(&account.name).into_response()
        }
        Ok(Ok(state::Changed::NameTaken)) => name_taken().into_response(),
        Ok(Err(error)) => {
            Problem::store("The account could not be changed", &error).into_response()
        }
        Err(error) => Problem::storage(
            "The account could not be changed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// Remove an account, and everything that proves it.
///
/// Role: `admin`.
#[utoipa::path(
    delete,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The account, its tokens and its sessions are gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The last administrator who can log in"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn delete_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };

    // One transaction: the guard, the delete, and the audit row. The verifier, the
    // tokens and the sessions go with the row by the cascade. The earlier design
    // removed a name from a configuration file and a credential from the store in two
    // writes that could not share a transaction, and a failure between them left a
    // credential that came back to life when the name was reused.
    let now = UnixSeconds::new(now_seconds());
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let removed = {
        let id = account.id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            let removed = auth.remove_account(&id, &by, now);
            if matches!(removed, Ok(state::Removed::Applied(_))) {
                settle_setup_token(&root, &auth);
            }
            removed
        })
        .await
    };
    match removed {
        Ok(Ok(state::Removed::Applied(_))) => {
            tracing::info!(target: "api::routes", by = %caller.name, user = %account.name, "an account was removed");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(state::Removed::Missing)) => no_such_account(&account.name).into_response(),
        Ok(Ok(state::Removed::LastAdministrator)) => {
            last_administrator(&account.name).into_response()
        }
        Ok(Err(error)) => {
            Problem::store("The account could not be removed", &error).into_response()
        }
        Err(error) => Problem::storage(
            "The account could not be removed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// End one session, off the request thread.
///
/// A write, so it waits for another writer like every other write to this store.
/// The answer is the store's, and a blocking task that did not run is a
/// failure to end the session rather than a session that ended.
async fn forgetting(state: &ApiState, id: &str) -> Result<bool, state::StoreError> {
    let auth = std::sync::Arc::clone(&state.auth);
    let id = id.to_string();
    match tokio::task::spawn_blocking(move || auth.forget_session(&id)).await {
        Ok(answer) => answer,
        Err(error) => Err(state::StoreError::Failed {
            operation: "ending a session",
            problem: crate::problem::ended(&error).to_string(),
        }),
    }
}

/// What was done to the accounts, and by whom.
///
/// Role: `admin`.
#[utoipa::path(
    get,
    path = "/api/accounts/history",
    tag = "accounts",
    params(AccountHistoryPage),
    responses(
        (status = 200, body = Vec<AccountChangeRow>, description = "One page of the changes, newest first, in the order of the writes. An empty array is the end of the history", example = json!([{"seq": 42, "at": 1789137416, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "password", "account": "7de6046c6554b95c", "name": "bob"}, {"seq": 41, "at": 1789137404, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "create", "account": "7de6046c6554b95c", "name": "bob", "detail": "operator"}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`before` is not a `seq`, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn account_history(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<
        axum::extract::Query<AccountHistoryPage>,
        axum::extract::rejection::QueryRejection,
    >,
) -> axum::response::Response {
    // An account is not configuration, so its history is not in the revisions.
    // It is here instead, beside the object it describes.
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    // A page that does not read is a problem document too, and it comes after the credentials,
    // as it does for `GET /api/revisions`.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, a seq, and `limit`, a number, each once",
        )
        .into_response();
    };
    let (before, limit) = match asked.read() {
        Ok(page) => page,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, move |store| {
        store.account_changes_page(before, limit)
    })
    .await
    {
        Ok(Ok(changes)) => Json(
            changes
                .iter()
                .map(|(seq, change)| AccountChangeRow::new(*seq, change))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Ok(Err(error)) => {
            Problem::storage("The account history could not be read", error).into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

/// What `GET /api/accounts/history` asks for: one page of the history.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AccountHistoryPage {
    /// List the changes with a smaller `seq` than this one. The next page takes the smallest `seq`
    /// of the page before. Absent, the page starts at the newest change.
    #[param(value_type = Option<u64>, example = 38)]
    pub before: Option<String>,
    /// The most rows the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
}

impl AccountHistoryPage {
    /// The page as numbers, or the problem that a parameter which does not read answers. The
    /// rules are those of [`RevisionPage`].
    fn read(&self) -> Result<(Option<u64>, usize), Problem> {
        let before = match self.before.as_deref() {
            None => None,
            Some(text) => Some(
                text.parse::<u64>()
                    .map_err(|_| Problem::bad_request(format!("before: {text:?} is not a seq")))?,
            ),
        };
        let limit = match self.limit.as_deref() {
            None => RevisionPage::DEFAULT,
            Some(text) => text
                .parse::<usize>()
                .map_err(|_| Problem::bad_request(format!("limit: {text:?} is not a number")))?,
        };
        if !(1..=RevisionPage::MOST).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {}",
                RevisionPage::MOST
            )));
        }
        Ok((before, limit))
    }
}

/// The account a request names, by identifier.
///
/// The identifier and not the name. A name moves: a rename plus a name that comes back
/// means a request written against the old name reaches whoever holds it now, and a
/// client that read a list and then acted on a row would act on a different account.
/// The identifier never moves and is never reused. Found by review.
async fn found(state: &ApiState, id: &str) -> Result<state::Account, Problem> {
    let asked = id.to_string();
    match auth::read(state, move |store| store.account(&asked)).await? {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(Problem::not_found(format!(
            "no account has the identifier {id}"
        ))),
        Err(error) => Err(Problem::store("The account could not be read", &error)),
    }
}

/// What the blocking task of a write of the accounts or the tokens holds until it ends: the charge
/// of the body that its fields are copied from. The handler awaits the task with no deadline of its
/// own, but the timeout of the request, or a client that goes away, drops the handler while the
/// task runs on. So the bytes stay counted until the task ends.
struct Held {
    _charge: Option<Arc<Charge>>,
    #[cfg(test)]
    stall: Option<crate::zone_records::Stall>,
}

#[cfg(test)]
thread_local! {
    /// A stall of the next task of a write of the accounts or the tokens on this thread, so a test
    /// holds the task past the answer of its handler.
    pub(crate) static HELD_STALL: std::cell::Cell<Option<crate::zone_records::Stall>> =
        const { std::cell::Cell::new(None) };
}

impl Held {
    /// The charge that the guard put in the request, and in a test the stall that the test set on
    /// this thread.
    fn of(charge: Option<axum::Extension<Arc<Charge>>>) -> Self {
        Self {
            _charge: charge.map(|axum::Extension(charge)| charge),
            #[cfg(test)]
            stall: HELD_STALL.with(std::cell::Cell::take),
        }
    }

    /// The first step of the task, which keeps what this returns until it ends. In a test, it says
    /// that the task started and waits until the test lets it go.
    fn begin(self) -> Self {
        #[cfg(test)]
        if let Some(stall) = &self.stall {
            let _ = stall.started.send(());
            let _ = stall.release.recv();
        }
        self
    }
}

/// Who the audit row says made the change.
fn actor(caller: &auth::Caller) -> state::Actor {
    state::Actor {
        id: caller.id.clone(),
        name: caller.name.clone(),
    }
}

/// The answer for a change to an account the store refused.
///
/// One function per outcome rather than one per operation. Each operation has its own
/// outcome type now, so what is shared is the wording for a refusal and not a
/// list of everything that can go wrong. Found by review.
fn no_such_account(name: &str) -> Problem {
    Problem::not_found(format!("{name} has no account"))
}

fn last_administrator(name: &str) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "last-administrator",
        "That is the last administrator who can log in",
        format!(
            "{name} is the only account that can change who exists and has a \
             password. Give somebody else that role and a password first"
        ),
    )
}

fn name_taken() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "name-taken",
        "That name is taken",
        String::from("another account already has it"),
    )
}

fn not_the_password_being_replaced() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "That is not the password being replaced",
        "changing your own password needs the current one",
    )
}

/// Write a setup token when nobody who can administer can log in any more.
///
/// After an account change rather than only at a start and a configuration change. An
/// account change is now the way a server loses its last administrator, so this is
/// where the way back in has to be written. Found by review.
///
/// On the blocking thread of the change, after it committed, so the answer comes after it and a
/// client that goes away while the change runs does not skip it. It never fails
/// the change.
fn settle_setup_token(state_root: &std::path::Path, auth: &state::AuthStore) {
    setup_token::after_a_change(state_root, auth, UnixSeconds::new(now_seconds()));
}

/// One account, as a read answers it. Never a verifier.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountRow {
    /// Immutable. What a change is recorded against, and what a rename does not
    /// move.
    pub id: String,
    /// What somebody types to log in: lower case letters, digits, and `-` `_` `.`.
    pub name: String,
    /// `admin`, `operator` or `viewer`.
    pub role: AccountRole,
    /// The name to show a person instead of the login name. Absent for an account
    /// without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// Whether this account has a password. An account can exist without one.
    pub can_log_in: bool,
    /// When the account was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
    /// When it last changed, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub updated_at: UnixSeconds,
}

impl From<&state::Account> for AccountRow {
    fn from(account: &state::Account) -> Self {
        Self {
            id: account.id.clone(),
            name: account.name.clone(),
            role: AccountRole::from(account.role),
            display: account.display.clone(),
            can_log_in: account.can_log_in(),
            created_at: account.created_at,
            updated_at: account.updated_at,
        }
    }
}

/// One account change, as a read answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountChangeRow {
    /// The place of the change in the order of the writes: it grows with each change and does
    /// not move. The next page takes the smallest `seq` of a page as `before`.
    #[schema(example = 42)]
    pub seq: u64,
    /// When it happened, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// Who did it, by identifier, or `setup` or `cli` for the ones nobody was logged
    /// in for.
    pub actor: String,
    /// The name that actor had at the time, so a reader recognises who it was without
    /// looking up a row that can be gone.
    // Here as well as the identifier because the store records both, and the first
    // version of this answer dropped this one. Found by review.
    pub actor_name: String,
    /// What was done: `create`, `rename`, `role`, `display`, `password`, `delete`,
    /// `token` or `revoke-token`.
    pub action: String,
    /// Which account it was done to, by identifier.
    pub account: String,
    /// The name that account had at the time.
    pub name: String,
    /// What changed, in a few words: the new role, the new name, or a token's label.
    /// Never a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AccountChangeRow {
    fn new(seq: u64, change: &state::AccountChange) -> Self {
        Self {
            seq,
            at: change.at,
            actor: change.actor.clone(),
            actor_name: change.actor_name.clone(),
            action: change.action.clone(),
            account: change.account.clone(),
            name: change.name.clone(),
            detail: change.detail.clone(),
        }
    }
}

/// An account to make.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct NewAccount {
    /// The name to log in with: lower case letters, digits, and `-` `_` `.`, at most
    /// 64 characters. Refused otherwise, so that one person cannot become two accounts.
    pub name: String,
    /// `admin`, `operator` or `viewer`. Required: there is no safe one to assume.
    pub role: String,
    /// The name to show a person instead of the login name. At most 128 characters and
    /// no control characters.
    #[serde(default)]
    pub display: Option<String>,
}

/// What to change about an account. Anything left out is left alone.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ChangeAccount {
    /// A new name: lower case letters, digits, and `-` `_` `.`, at most 64 characters.
    /// The tokens and the sessions stay, because they hang off the identifier rather
    /// than the name.
    #[serde(default)]
    pub name: Option<String>,
    /// A new role: `admin`, `operator` or `viewer`.
    #[serde(default)]
    pub role: Option<String>,
    /// The name to show, at most 128 characters and no control characters. An empty
    /// string clears it.
    #[serde(default)]
    pub display: Option<String>,
}

/// Change the settings this names, and leave the rest of the file alone.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = ServerPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A key of a table, such as `zones`, goes one at a time by its dotted name, such as `zones.default_ttl`: the table sent whole as an object is refused. A list of tables, `forward` or `negative_trust_anchor`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused",
        example = json!({"max_retries": 4, "zones.default_ttl": 600}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:2644e6b680cedf4d73fba923"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // Which settings this change turns off, decided before it applies because that
    // is when the old value is still readable. The counting happens after, so a row
    // written in between is in the number.
    let turned_off = turning_off(&state, &body);
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Server,
        &body,
        &caller,
        turned_off,
        keep,
    )
    .await
}

/// Which privacy settings this change turns off.
///
/// Read before the change applies, because that is when the value it replaces is
/// still there. Empty when the body turns nothing off.
fn turning_off(state: &ApiState, body: &str) -> Vec<query_log::Column> {
    let Ok(asked) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let running = state.live.snapshot();

    let mut turned_off = Vec::new();
    for (setting, column, was_on) in [
        (
            "store_names",
            query_log::Column::Name,
            running.server.store_names(),
        ),
        (
            "store_clients",
            query_log::Column::Client,
            running.server.store_clients(),
        ),
    ] {
        if was_on && asked.get(setting).and_then(serde_json::Value::as_bool) == Some(false) {
            turned_off.push(column);
        }
    }
    turned_off
}

/// What the log still carries for each of those columns.
///
/// Counted **after** the change, so a row written between the request and the
/// change is in the number. A column whose count cannot be read is still reported,
/// without a number: absent is not zero. Found by review.
async fn still_carried(state: &ApiState, columns: Vec<query_log::Column>) -> Vec<StillStored> {
    if columns.is_empty() {
        return Vec::new();
    }
    let clear_with = String::from("POST /api/queries/redact");
    let Some(store) = state.queries.clone() else {
        return columns
            .into_iter()
            .map(|column| StillStored {
                column: QueryColumn::from(column),
                rows: None,
                clear_with: clear_with.clone(),
            })
            .collect();
    };

    // Counting is a read of the database, so it goes to a blocking thread.
    let counted = tokio::task::spawn_blocking(move || {
        columns
            .into_iter()
            .map(|column| (column, store.carrying(column)))
            .collect::<Vec<_>>()
    })
    .await;

    match counted {
        Ok(counted) => counted
            .into_iter()
            .filter_map(|(column, rows)| match rows {
                // Nothing carries it, so there is nothing to tell anybody about.
                Ok(0) => None,
                Ok(rows) => Some(StillStored {
                    column: QueryColumn::from(column),
                    rows: Some(rows),
                    clear_with: clear_with.clone(),
                }),
                Err(error) => {
                    // A log that opens, or that is off, has a count nobody knows yet. That is not
                    // a fault of the count, and the open logs its own failure, so no warning
                    // here.
                    if matches!(error, state::StoreError::Starting | state::StoreError::Off) {
                        tracing::debug!(target: "api::routes", %error, "the query log cannot count what it carries now");
                    } else {
                        tracing::warn!(target: "api::routes", %error, "could not count what the query log still carries");
                    }
                    Some(StillStored {
                        column: QueryColumn::from(column),
                        rows: None,
                        clear_with: clear_with.clone(),
                    })
                }
            })
            .collect(),
        Err(error) => {
            tracing::warn!(target: "api::routes", error = %crate::problem::ended(&error), "the count of what the query log carries did not finish");
            Vec::new()
        }
    }
}

/// Change what this machine does, one setting at a time.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::NodePatch,
        description = "The settings to change. Anything left out is left alone. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`",
        example = json!({"udp_workers": 4}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Node,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace the whole file with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this server forwards to\nforwarders = [\"1.1.1.1\", \"9.9.9.9\"]\nmax_retries = 3\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:57bd2e94af10c8d63e0b95f2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(&state, &headers, SettingsFile::Server, &body, &caller, keep).await
}

/// Replace `node.toml` with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this machine answers on\nlisten = [\"127.0.0.1:5300\"]\nudp_workers = 4\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:c8a4f61b0d97e532ab146d80"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(&state, &headers, SettingsFile::Node, &body, &caller, keep).await
}

/// Replace `file` with the text of `body`: one `ReplaceFile`.
///
/// The payload comes from the body alone, as for [`patch_file`]. The applier adds a
/// `blocking.toml` or a `clients.toml` that the generation does not hold, under its lock. The
/// write keeps `keep`, the charge of the body, as [`patch_file`] does.
pub(crate) async fn replace_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &[u8],
    caller: &auth::Caller,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match replace_payload(file, body) {
        Ok(payload) => apply(state, headers, payload, caller, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `ReplaceFile` of `file` with the text of `body`. A body that is not UTF-8 is not a
/// configuration file, and it used to answer with the framework's bare status rather than a
/// problem document. Found by review.
pub(crate) fn replace_payload(file: SettingsFile, body: &[u8]) -> Result<Payload, Problem> {
    Ok(Payload::ReplaceFile {
        path: PathBuf::from(file.path()),
        content: crate::problem::text_of(body)?,
    })
}

/// What a first boot is asked for: the token, and who the first administrator is.
// Its `Debug` shows neither the token, nor the name, nor the password. The name is text of the
// caller, which can be a password typed into the wrong field.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Setup {
    /// The token from the file in the state root.
    pub token: String,
    /// The name the first administrator will have: lower case letters, digits, and
    /// `-` `_` `.`, at most 64 characters.
    pub user: String,
    /// Their password, at least 12 characters. There are no rules about which
    /// characters: length is what makes a password hard to guess.
    pub password: String,
}

impl std::fmt::Debug for Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Setup")
            .field("token", &"<redacted>")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Who somebody is, after they proved it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Identity {
    /// The account's immutable identifier, which is what a change to this account
    /// names.
    // Here because only an administrator reads the account list, so without it somebody
    // who is not one had no way to learn the identifier their own password change needs.
    // Found by review.
    pub id: String,
    /// The name that account logs in with.
    pub user: String,
    /// `admin`, `operator` or `viewer`.
    pub role: AccountRole,
    /// The value a page echoes in the `x-csrf-token` header, for a session. A
    /// bearer token needs none, because a browser does not send one by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// When the session ends, in seconds since the Unix epoch: eight hours after the login. A read
    /// of the session does not move it. Absent where no session started.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UnixSeconds>,
}

/// Create the first administrator, once, with the setup token.
///
/// Open: no credentials, because the token is the credential and it works once.
#[utoipa::path(
    post,
    path = "/api/setup",
    tag = "session",
    security(),
    request_body(content = Setup, example = json!({"token": "aa11bb22cc33.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a", "user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "The first administrator now exists", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Not the setup token, or it is spent"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name this server will not carry, or a password too short to be one"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or hashing the password. The answer names no cause, and the log of the server says why"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "An account with that name already exists"),
    ),
)]
async fn setup(
    State(state): State<ApiState>,
    crate::guard::Client(address): crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::problem::Body(asked): crate::problem::Body<Setup>,
) -> axum::response::Response {
    let now = UnixSeconds::new(now_seconds());
    let presented = tadoru_core::Secret::new(asked.token);
    let Some(token) = tadoru_core::Presented::parse(presented.expose()) else {
        return Problem::bad_request("that is not a setup token").into_response();
    };
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        address,
        &format!("setup {}", token.id),
    );
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };

    // The name is checked here, before anything is written, so a name this server
    // will not carry does not spend the token.
    let name = asked.user.trim().to_string();
    if let Err(error) = tadoru_core::check_name(&name) {
        return Problem::invalid_account(error.to_string()).into_response();
    }
    if asked.password.chars().count() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // The token is checked **before** anything is written. Writing the identity
    // first let anybody who reaches the socket send a token of their own invention
    // and have the name they chose become an administrator: the request answered
    // 401 and the role was already in `users.toml`. Found by review, and it was the
    // worst defect in this file.
    // Through the places of the reads, before the permit of the hash: the route is open, so a
    // stranger chooses how many of these arrive at once.
    let checked = {
        let id = token.id.clone();
        let secret = token.secret.clone();
        // The read holds the token of the body and can run past `accounts-busy`, so it keeps the
        // charge of the body too.
        let kept = charge
            .as_ref()
            .map(|axum::Extension(charge)| Arc::clone(charge));
        auth::read(&state, move |store| {
            let _kept = &kept;
            Ok(store.token(&id)?.is_some_and(|row| {
                row.kind == state::TokenKind::Setup
                    && row.usable_at(now)
                    && tadoru_core::token_matches(&secret, &row.verifier)
            }))
        })
        .await
    };
    match checked {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            attempt.failed();
            return refuse_setup().into_response();
        }
        // A stranger who holds no token reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
    }

    // The identity and the credential are one row and one transaction, so there is
    // no order to get right and nothing to leave half done. The earlier design wrote
    // the identity through the configuration write path and the verifier to the
    // store, and had to reason about which order left the safer wreckage.
    //
    // Hashing is deliberately slow, so it goes to a blocking thread, and it takes a
    // permit first: argon2id asks for 19 MiB a time, and a caller who can start any
    // number of them at once can take the machine's memory instead of guessing a
    // password. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let secret = tadoru_core::Secret::new(asked.password);
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let held = Held::of(charge);
    let redeemed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // The check above is repeated here, inside the step that spends the token,
        // because another request can have spent it in between.
        let Some(row) = auth.token(&token.id)? else {
            return Ok(None);
        };
        if row.kind != state::TokenKind::Setup
            || !row.usable_at(now)
            || !tadoru_core::token_matches(&token.secret, &row.verifier)
        {
            return Ok(None);
        }
        let verifier = match tadoru_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };
        let redeemed = auth
            .redeem_setup_token(&row.id, &name, &verifier, now)
            .map_err(Refusal::from)?;
        // The file goes with the row, so the state root does not keep a secret that no longer
        // works. In the step that spent the token, so a client that goes away does not leave it.
        if redeemed.is_some()
            && let Err(error) = setup_token::forget(&root, &auth)
        {
            tracing::warn!(target: "api::routes", %error, "the setup token was redeemed and its file stayed");
        }
        Ok(redeemed)
    })
    .await;

    match redeemed {
        Ok(Ok(Some(set_up))) => {
            // Which of the two it was. A token redeemed under the name of an
            // administrator nobody could log in as sets a password on that account,
            // and reporting a creation for it says something untrue. Found by
            // review.
            match &set_up {
                state::SetUp::Created(account) => {
                    tracing::info!(target: "api::routes", user = %account.name, "the first administrator was created");
                }
                state::SetUp::Mended(account) => {
                    tracing::info!(
                        target: "api::routes",
                        user = %account.name,
                        "the setup token set the password of an administrator nobody could log in as"
                    );
                }
            }
            attempt.succeeded();
            let account = set_up.into_account();
            Json(Identity {
                id: account.id,
                user: account.name,
                role: AccountRole::from(account.role),
                csrf: None,
                expires_at: None,
            })
            .into_response()
        }
        Ok(Ok(None)) => {
            attempt.failed();
            refuse_setup().into_response()
        }
        Ok(Err(refusal)) => unwritten_setup(refusal).into_response(),
        Err(error) => {
            tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written").into_response()
        }
    }
}

/// The answer to a refusal of `POST /api/setup`. A refusal the caller caused, such as a name
/// another account has, keeps its answer. Any other is a 500 with no cause in it.
fn unwritten_setup(refusal: Refusal) -> Problem {
    match refusal {
        Refusal::Store(error @ state::StoreError::Refused { .. }) => {
            Problem::store("The credential could not be written", &error)
        }
        Refusal::Store(error) => {
            tracing::error!(target: "api::routes", %error, "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written")
        }
        Refusal::Hashing(problem) => {
            tracing::error!(target: "api::routes", %problem, "the password of the first administrator could not be hashed");
            failed_setup("The password could not be hashed")
        }
        Refusal::Damaged(problem) => {
            tracing::error!(target: "api::routes", %problem, "a stored password verifier could not be read");
            failed_setup("The stored password could not be read")
        }
    }
}

/// A 500 of `POST /api/setup`, with no cause in it.
fn failed_setup(title: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        title,
        "the server could not finish the setup. The log of the server says why",
    )
}

/// Whether this server still needs its first administrator, and whether the setup token in the
/// state root still works. A token that expired is not usable, and a restart of the server writes
/// a new one.
///
/// Open: it needs no credential, and it ignores one that the request carries. The answer names
/// no token and no path.
#[utoipa::path(
    get,
    path = "/api/setup",
    tag = "session",
    security(),
    responses(
        (status = 200, body = setup_token::SetupState, description = "Where setup stands. `token_usable` is there while `needed` is true", examples(
            ("needed" = (summary = "Nobody can administer this server yet, and the token in the state root expired", value = json!({"needed": true, "token_usable": false}))),
            ("set_up" = (summary = "An administrator can log in", value = json!({"needed": false}))),
        )),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed. The answer names no cause, and the log of the server says why"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn setup_state(State(state): State<ApiState>) -> axum::response::Response {
    let root = state.config.roots().state.path.clone();
    let now = UnixSeconds::new(now_seconds());
    match auth::read(&state, move |store| setup_token::status(&root, store, now)).await {
        Ok(Ok(answer)) => Json(answer).into_response(),
        // A stranger reads this answer, so the cause goes to the log and not to the detail.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
        // The budget of the read ran out, which names no cause either.
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            problem.into_response()
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
    }
}

/// The 500 of `GET /api/setup`, with no cause in it.
fn unreadable_setup() -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The state of setup could not be read",
        "the store could not be read. The log of the server says why",
    )
}

/// The longest label a token can carry.
///
/// Long enough for a sentence about what the token is for, and far short of what the
/// store refuses, so a caller sees 422 rather than a storage failure.
pub const LABEL_LENGTH: usize = 200;

/// The shortest password this server accepts.
///
/// Twelve, and no rules about which characters. Length is what makes a password
/// hard to guess, and a rule about punctuation mostly makes people write it down.
pub const PASSWORD_LENGTH: usize = 12;

/// Why a login could not be decided, once its account was read.
///
/// A verifier this build cannot read is a damaged row: it is logged, and answered as a wrong
/// password, so the answer does not tell a stranger which names have an account.
#[derive(Debug)]
enum Checked {
    Damaged { account: String, problem: String },
}

/// Why the credential could not be written.
#[derive(Debug)]
enum Refusal {
    Store(state::StoreError),
    Hashing(String),
    /// A stored verifier this build cannot read, which is a damaged row.
    Damaged(String),
}

impl Refusal {
    fn into_problem(self) -> Problem {
        match self {
            Self::Store(error) => Problem::store("The credential could not be written", &error),
            Self::Hashing(problem) => Problem::storage("The password could not be hashed", problem),
            Self::Damaged(problem) => Problem::storage(
                "The stored password could not be read",
                format!(
                    "this account's password verifier is damaged, so no password can be \
                     checked against it: {problem}. An administrator can set a password \
                     for the account again"
                ),
            ),
        }
    }
}

impl From<state::StoreError> for Refusal {
    fn from(error: state::StoreError) -> Self {
        Self::Store(error)
    }
}

/// What a login is asked for.
// Its `Debug` shows neither the name nor the password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Login {
    /// The name the account logs in with.
    pub user: String,
    /// The password. A wrong one costs the same time as a name that does not exist.
    pub password: String,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Log in, and get a session cookie.
///
/// Open: no credentials, because this is where credentials are presented.
#[utoipa::path(
    post,
    path = "/api/session",
    tag = "session",
    security(),
    request_body(content = Login, example = json!({"user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "Logged in, with the cookie set. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Those are not credentials this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts for that name from this caller. The count is per caller, so one caller cannot lock a name out for another"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed. The answer names no cause, and the log of the server says why"),
    ),
)]
async fn log_in(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    crate::auth::FromPeer(from): crate::auth::FromPeer,
    crate::guard::Client(address): crate::guard::Client,
    crate::problem::Body(asked): crate::problem::Body<Login>,
) -> axum::response::Response {
    let now = UnixSeconds::new(now_seconds());
    let name = asked.user.trim().to_string();
    // The caller and the name together, rather than the name alone. A limiter keyed on the
    // name is a way to lock somebody out: ten wrong passwords for a name you do not own
    // refuse that name to whoever does. The kernel says which uid asked and a caller cannot
    // claim one, so a guess costs the guesser their own bucket. Found by review.
    //
    // The kernel's word rather than the decision `FromSocket` carries. That decision holds two
    // uids, and the group an operator grants this socket to is larger, so keying on it left
    // every other member of the group sharing one bucket per name. Review found that as well.
    //
    // A connection whose uid nothing could read shares one bucket per name, which is what every
    // caller did before. On a TCP door the client of `Remote` takes the place of the uid, with
    // the keys of its address as well.
    let guessing = match (address, from) {
        (Some(_), _) => format!("user {name}"),
        (None, Some(local)) => format!("uid:{} {name}", local.uid),
        (None, None) => format!("unknown {name}"),
    };
    // A check before the wait, so a stranger past a limit costs no hash, and the reservation
    // after it, so the logins that wait hold no room of the tries in flight.
    let keys = crate::auth::Key::of(crate::auth::Class::Login, address, &guessing);
    if let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }

    // One read, of one row. The role and the verifier are the same object now,
    // so a login cannot see one of them and miss the other. It goes through the
    // places of the reads before the permit of the hash, so a stalled store answers 503 and
    // holds no permit of the hash. Every name is read, so the time tells nothing.
    let user = name.clone();
    let account = match auth::read(&state, move |store| store.account_named(&user)).await {
        Ok(Ok(account)) => account,
        // A stranger reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
    };
    let password = tadoru_core::Secret::new(asked.password);
    // A permit before the hash, because argon2id asks for 19 MiB each time and a
    // caller can start as many logins as they like. Found by review.
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };
    // The id and the name of the stored account, which the count of the account and the line of
    // a failed login name. The typed name is text of the caller, so the line never holds it.
    let stored = account
        .as_ref()
        .map(|found| (found.id.clone(), found.name.clone()));
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A name with no account, or an account with no password, is hashed against a
        // verifier of our own, so the answer takes as long as a real one. Without
        // this, a name that does not exist answers at once and a probe learns which
        // names do.
        let verifier = account
            .as_ref()
            .and_then(|account| account.verifier.clone())
            .unwrap_or_else(|| ABSENT_VERIFIER.clone());
        // A verifier this build cannot read is a damaged row, not a wrong password, and the
        // operator must learn of it, so the cause goes to the log. The caller gets the answer
        // of a wrong password, because a different one tells a stranger which names have an
        // account. The password is then checked against the verifier of our own, so the
        // damage costs a full hash and the time does not tell either.
        let matched = match tadoru_core::verify_password(&password, &verifier) {
            Ok(matched) => matched,
            Err(problem) => {
                let _ = tadoru_core::verify_password(&password, &ABSENT_VERIFIER);
                return Err(Checked::Damaged {
                    account: account.map(|account| account.name).unwrap_or_default(),
                    problem: problem.to_string(),
                });
            }
        };
        Ok::<Option<state::Account>, Checked>(account.filter(|_| matched))
    })
    .await;

    let account = match checked {
        Ok(Ok(account)) => account,
        // Logged here, answered below as a wrong password. The name is the stored row's, and the
        // typed name is in no line.
        Ok(Err(Checked::Damaged { account, problem })) => {
            tracing::error!(
                target: "api::routes",
                %account,
                %problem,
                "a stored password verifier is not one this build can read"
            );
            None
        }
        Err(error) => {
            tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
    };

    let Some(account) = account.filter(|account| account.can_log_in()) else {
        attempt.failed();
        let stored = stored
            .as_ref()
            .map(|(id, name)| (id.as_str(), name.as_str()));
        state.attempts.account_failed(stored);
        // The client on a TCP door, and the uid on the socket. Never the password, and never
        // the typed name: the name of the stored account where the login found one, and "an
        // unknown name" where it found none.
        let uid = from.map(|local| local.uid);
        tracing::info!(
            target: "api::routes",
            ?door,
            client = address.map(tracing::field::display),
            uid,
            user = stored.map_or("an unknown name", |(_, name)| name),
            "a login failed"
        );
        return Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Those are not credentials this server knows",
            "the name or the password is wrong",
        )
        .into_response();
    };
    attempt.succeeded();

    let (presented, whole) = tadoru_core::Presented::generate();
    let csrf = tadoru_core::Secret::generate(32);
    let session = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: account.id.clone(),
        csrf: csrf.expose().to_string(),
        created_at: now,
        expires_at: UnixSeconds::new(now.value().saturating_add(auth::SESSION_LIFETIME)),
    };
    // Only while the account's verifier is still the one this login checked. A
    // password reset can land between the hash above and this write, and it deletes
    // the sessions: without the check, this then writes one made with the password the
    // reset replaced. Found by review.
    let Some(expected) = account.verifier.as_deref() else {
        return Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Those are not credentials this server knows",
            "the name or the password is wrong",
        )
        .into_response();
    };
    let started = {
        let auth = std::sync::Arc::clone(&state.auth);
        let session = session.clone();
        let expected = expected.to_string();
        tokio::task::spawn_blocking(move || auth.start_session(&session, &expected)).await
    };
    match started {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            return Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "That password was changed while you were logging in",
                "log in again with the password it was changed to",
            )
            .into_response();
        }
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the session of a login could not be started");
            return failed_login("The session could not be started").into_response();
        }
        Err(error) => {
            tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the task that starts the session of a login did not finish");
            return failed_login("The session could not be started").into_response();
        }
    }
    // Housekeeping, not enforcement: the read refuses an expired session, and this
    // keeps the table from growing for ever.
    // The sessions that have run out, on the way past. Not worth its own request and
    // not worth the request thread either.
    {
        let auth = std::sync::Arc::clone(&state.auth);
        tokio::task::spawn_blocking(move || {
            let _ = auth.prune_sessions(now);
        });
    }

    let cookie = auth::session_cookie(door, whole.expose(), auth::SESSION_LIFETIME);
    (
        [
            (header::SET_COOKIE, cookie),
            (header::VARY, String::from("Cookie")),
        ],
        Json(Identity {
            id: account.id,
            user: account.name,
            role: AccountRole::from(account.role),
            csrf: Some(csrf.expose().to_string()),
            expires_at: Some(session.expires_at),
        }),
    )
        .into_response()
}

/// The session of the cookie, read back, so a page that reloads keeps its session.
///
/// Role: any role, with a session cookie. The read does not move the end of the session. A bearer
/// token is refused, because it has no session, and the socket proves nobody here.
#[utoipa::path(
    get,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `tadoru_session=<id>.<secret>`. This route is for a cookie only"),
    ),
    responses(
        (status = 200, body = Identity, description = "The session of the cookie, with its forgery token and its end. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route reads a cookie's session"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session: no cookie, a cookie this server does not know, or a session that ended"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed"),
    ),
)]
async fn read_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let (caller, session) = match auth::current_session(&state, &headers, client, now_seconds).await
    {
        Ok(found) => found,
        Err(problem) => return problem.into_response(),
    };
    (
        [(header::VARY, "Cookie")],
        Json(Identity {
            id: caller.id,
            user: caller.name,
            role: AccountRole::from(caller.role),
            csrf: Some(session.csrf),
            expires_at: Some(session.expires_at),
        }),
    )
        .into_response()
}

/// End this session.
///
/// Role: any role, and your own session only. For a cookie rather than a bearer
/// token.
#[utoipa::path(
    delete,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `tadoru_session=<id>.<secret>`. This route is for a cookie only"),
        ("x-csrf-token" = String, Header, description = "The forgery token the login answered with. Required here, because another site must not be able to log somebody out"),
    ),
    responses(
        (status = 204, description = "The session is over"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route ends a cookie's session"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session to end"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The session's forgery token is missing or wrong"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Ending the session failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn log_out(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Not `writer`: ending your own session is not a configuration change, and a
    // viewer who could not log out would be a viewer who cannot stop being logged
    // in. It still needs the forgery token, because another site must not be able
    // to log somebody out. Found by review.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if caller.how != auth::How::Session {
        return auth::not_a_session().into_response();
    }

    if let Some(id) = auth::session_id(&headers)
        && let Err(error) = forgetting(&state, &id).await
    {
        return Problem::storage("Ending the session failed", error).into_response();
    }
    // The cookie goes as well, or the browser keeps sending one that is dead.
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, auth::session_cookie(door, "", 0))],
    )
        .into_response()
}

/// The clients and the groups of the running revision, and `clients.toml` as that revision holds
/// it.
///
/// Two lists, and a client carries the name of its group rather than a copy of the policy. To read
/// what one machine is tested against, take its `group` and find that name in `groups`. The lists
/// answer what a query gets, and `file` answers what the file says.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientPolicy {
    /// Every client this revision names, `default` first.
    pub clients: Vec<ClientRow>,
    /// Every group this revision holds, `default` first.
    pub groups: Vec<ClientGroup>,
    /// `clients.toml` as the running revision holds it, in the shape that a change of the file
    /// takes back. A top-level key the file leaves out is left out here too, and a key that an
    /// entry leaves out is `null`. A file that is not there is an object with no key.
    ///
    /// It differs from the lists in three places. The lists name `default` as a client, give the
    /// group of a client that names none, and count the entries of a group that the file lists.
    pub file: config::raw::Clients,
}

/// One client, the group whose policy applies to it, and the selectors that pick it.
///
/// The selectors are the ones the server matches with, as the running revision checked them, and
/// not the text of the file: `file` of the answer holds that.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientRow {
    /// The name a log row carries. `default` is the client every unmatched query gets.
    pub name: String,
    /// The group this client joined, or `default` where it named none.
    pub group: String,
    /// The source addresses that are this client, sorted, such as `192.168.1.20`. Empty for
    /// `default`.
    pub addresses: Vec<String>,
    /// The prefixes whose addresses are this client, longest first, such as `192.168.20.0/24`. A
    /// prefix of one address reads as the address alone, such as `192.0.2.9`. Empty for
    /// `default`.
    pub subnets: Vec<String>,
    /// The listening addresses of this server that make a query this client, sorted. Empty for
    /// `default`.
    pub arrived_on: Vec<String>,
}

/// One group, as the running revision holds it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientGroup {
    /// What the group is called, which is what a blocked row carries in `block_group`.
    pub name: String,
    /// What the file wrote: `all` for `sources = "all"`, or `named` for a list of ids.
    pub sources: GroupSources,
    /// Which sources that is in this revision, in the order they are tried.
    ///
    /// Beside the word rather than instead of it. `all` follows a source added tomorrow and a
    /// list does not, so an answer holding the resolved list alone cannot say whether the next
    /// revision changes this group.
    pub resolved_sources: Vec<String>,
    /// Whether anything is tested for this group at all. `false` blocks nothing, including the
    /// names the group itself names.
    pub blocking: bool,
    /// How many names of its own this group blocks, above the baseline entries.
    pub blocks: usize,
    /// How many names of its own this group allows.
    pub allows: usize,
    /// What a blocked answer is for this group: `zero`, `nodata`, `nxdomain` or `address`.
    ///
    /// Absent where the group names no mode, and then the `blocking.toml` answer applies. This is
    /// the group's own setting rather than the answer resolved out of the two files.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub mode: Option<BlockedMode>,
    /// The IPv4 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v4: Option<String>,
    /// The IPv6 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v6: Option<String>,
    /// Whether this group tests the names inside an answer as well as the name asked for.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies. The
    /// group's own setting rather than the answer resolved out of the two files, the same as
    /// `mode`.
    //
    // Review found the field missing from a route that otherwise described a group whole. A plain
    // comment, because the generated page is for whoever runs the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cname_blocking: Option<bool>,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group, which tells Firefox
    /// that this network filters DNS.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies, the
    /// same as `mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary: Option<bool>,
    /// What this group does about the two names Apple Private Relay starts up through: `allow` or
    /// `block`.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub private_relay: Option<PrivateRelay>,
}

/// The clients and the groups the server is running, and `clients.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. Both read the file of the
/// running revision from the disk, so a copy of `clients.toml` that is damaged fails both.
///
/// Role: any role. On the socket, the server's own uid or root needs no credential. Any
/// role sees the addresses, the subnets and the listening addresses that pick each client, in the
/// lists and in `file`. It is policy rather than content: no query and no address that asked.
#[utoipa::path(
    get,
    path = "/api/clients",
    tag = "clients",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the policy and the file as JSON"),
    ),
    responses(
        (
            status = 200,
            body = ClientPolicy,
            description = "The clients, their selectors and the groups of the running revision, and the file as that revision holds it. Any role sees the addresses, the subnets and the listening addresses that pick each client. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `clients.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"clients": [{"name": "default", "group": "default", "addresses": [], "subnets": [], "arrived_on": []}, {"name": "kids-tablet", "group": "kids", "addresses": ["192.168.1.20"], "subnets": [], "arrived_on": []}], "groups": [{"name": "default", "sources": "all", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 0, "allows": 0}, {"name": "kids", "sources": "named", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 2, "allows": 1, "mode": "nxdomain"}], "file": {"client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "subnets": null, "arrived_on": null, "group": "kids"}], "group": [{"name": "kids", "sources": ["hagezi-pro"], "blocking": null, "allow": ["school.example.org"], "block": ["games.example.net", "video.example.net"], "mode": "nxdomain", "block_v4": null, "block_v6": null, "cname_blocking": null, "canary": null, "private_relay": null}]}}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading `clients.toml` of the running revision failed, for either answer"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word on the socket proves a reader here, for `tadoru config show clients.toml`
    // against a running server. Of the routes of `blocking.toml` and `clients.toml`, the socket's
    // word counts for these eight alone.
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }

    // From the snapshot, so this answers the policy the query path is using. The text, `file` and
    // the tag are of its revision, read from its generation and not from the config root, which
    // can hold an edit nobody adopted.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Clients, snapshot.revision).await;
    }
    // The file as it was written, because a checked group holds compiled entries and not the
    // names. A file that cannot be read is a 500 rather than an answer without it, which a form
    // would save as no clients.
    let file = match clients_file_at(&state, snapshot.revision).await {
        Ok(file) => file,
        Err(problem) => return problem,
    };
    // What `sources = "all"` means in this revision. Every source `blocking.toml` defines, in the
    // order the file wrote them, which is the order the binary builds the keys in
    // (`build_groups` in `tadoru/src/main.rs`).
    let every: Vec<String> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| String::from(source.id().as_str()))
        .collect();
    let groups: Vec<ClientGroup> = snapshot
        .clients
        .groups()
        .iter()
        .map(|group| ClientGroup {
            name: String::from(group.name.as_str()),
            sources: GroupSources::from(&group.sources),
            resolved_sources: match &group.sources {
                config::clients::Selection::AllEnabled => every.clone(),
                // Every id here names a source this revision defines, because a group naming one
                // nothing defines is a refused revision.
                config::clients::Selection::Only(named) => {
                    named.iter().map(|id| String::from(id.as_str())).collect()
                }
            },
            blocking: group.blocking,
            blocks: group.entries.block_rules(),
            allows: group.entries.allow_rules(),
            mode: group.blocked.map(BlockedMode::from),
            block_v4: group
                .blocked
                .and_then(|blocked| blocked.v4())
                .map(|four| four.to_string()),
            block_v6: group
                .blocked
                .and_then(|blocked| blocked.v6())
                .map(|six| six.to_string()),
            cname_blocking: group.cname_blocking,
            canary: group.canary,
            // The word the file writes rather than the bool the code checks, because an answer
            // that a command sends back has to read as the file it came from.
            private_relay: group.private_relay_blocked.map(PrivateRelay::of),
        })
        .collect();
    let table = snapshot.clients.clients();
    let clients: Vec<ClientRow> = table
        .rows()
        .map(|(id, name, group)| {
            let selectors = table.selectors(id);
            let shown = |addresses: &[std::net::IpAddr]| -> Vec<String> {
                addresses.iter().map(ToString::to_string).collect()
            };
            ClientRow {
                name: String::from(name.as_str()),
                // The name of that group, or `default` for an id the group list does not hold. One
                // file is checked as one value, so a published snapshot cannot disagree with itself.
                // `pipeline::Groups::at` answers the same way for an id past its end, so this answers
                // what the query path does to that client rather than a refusal about it.
                group: String::from(
                    snapshot
                        .clients
                        .group(group)
                        .map_or(tadoru_core::GroupName::default_group(), |found| {
                            found.name.clone()
                        })
                        .as_str(),
                ),
                addresses: shown(selectors.addresses()),
                subnets: selectors
                    .subnets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                arrived_on: shown(selectors.arrived_on()),
            }
        })
        .collect();
    let revision = snapshot.revision;
    drop(snapshot);

    tagged(
        &state,
        revision,
        Json(ClientPolicy {
            clients,
            groups,
            file,
        }),
    )
    .await
}

/// Change the clients or the groups of `clients.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::ClientsPatch,
        description = "The lists to change, `client`, `group` or both, as `file` of `GET /api/clients` gives them. A list left out is left alone. A list goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. A key of an entry sent as `null` is left out of the entry. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, so `file` of a read sent back spends no revision. An empty list or `null` takes every block out. The two lists are checked together and with `blocking.toml`, so a group renamed goes in one body with the clients that name it. A server that has no `clients.toml` gets one with the first change that writes an entry, and a change that leaves it empty adds none and spends no revision",
        example = json!({"group": [{"name": "kids", "sources": ["hagezi-pro"], "block": ["games.example.net"]}], "client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "group": "kids"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:5c7e02a9d14b3f68e1a0b7c4"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A client, a group or a list the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone. The applier checks the two files
    // together under its lock, so a change of `blocking.toml` that races this one sees its result.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `clients.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. The file is checked whole and with `blocking.toml`. A server that has no `clients.toml` gets one, and an empty body writes an empty file, so no client and no group but `default` is left",
        example = "# the devices of the house\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\n[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.20\"]\ngroup = \"kids\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:4b8e1f06c27d93a5e0c1b7d2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`. The applier checks the file
    // whole and with `blocking.toml` under its lock, so a change of that file that races this one
    // sees its result.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        keep,
    )
    .await
}

/// What a range query asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Range {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means the
    /// oldest row the log still holds.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. Left out, there is no upper end, so a
    /// row of the current second, or one with an `at` ahead of the clock of this server, comes
    /// too.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
    /// One client's address. Leave it out for every client.
    #[param(example = "192.0.2.10")]
    pub client: Option<String>,
    /// One name, in any case: the log holds each name in lower case. Letters outside ASCII are
    /// refused: send the `xn--` form of the name. With `store_names` off, a new row holds no
    /// name, and this does not find it.
    pub name: Option<String>,
    /// With `name`: `true` finds the names under it too, on a boundary of labels. `false` by
    /// default. Not without `name`, and not with the root.
    #[param(value_type = Option<bool>)]
    pub subtree: Option<String>,
    /// Part of a name, in any case: the rows whose name holds this text. It is a plain substring
    /// with no wildcard, so `%` and `_` are characters too. It matches the name as the log writes
    /// it: in lower case, with its last dot, and with a byte outside ASCII as its escape, such as
    /// `\195`. 1 to 255 characters from `!` to `~`: a rule of the search, so a name with many
    /// escapes can be longer. It combines with every other filter, and `name` and `subtree` work
    /// as before. With `store_names` off, a new row holds no name, and this does not find it.
    #[param(max_length = 255, min_length = 1)]
    pub name_contains: Option<String>,
    /// Record types by name, such as `AAAA` or `TYPE65`, or by number, separated by commas: any of
    /// them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub qtype: Option<String>,
    /// Response codes by name, such as `SERVFAIL` or `RCODE23`, or by number up to 4095,
    /// separated by commas: any of them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub rcode: Option<String>,
    /// `true` finds the failed answers: a query, not blocked, with a code other than NOERROR and
    /// NXDOMAIN. `false` finds every other row.
    #[param(value_type = Option<bool>)]
    pub failure: Option<String>,
    /// Sources, separated by commas: any of them matches. `cache`, `stale`, `synthesized`,
    /// `forwarded`, `recursed`, `local` or `blocked`. 16 at most.
    #[param(value_type = Option<Vec<QuerySource>>, style = Form, explode = false)]
    pub source: Option<String>,
    /// Policies, separated by commas: any of them matches. `applied`, `bypassed`, `disabled`
    /// or `group-off`. 16 at most.
    #[param(value_type = Option<Vec<QueryPolicy>>, style = Form, explode = false)]
    pub policy: Option<String>,
    /// One group, as `client_group` names it. A row of a build before that column has none, and
    /// neither has a new row written with `store_clients` off, so this does not find them.
    pub group: Option<String>,
    /// One client, as `client_name` names it. A new row written with `store_clients` off has
    /// none, so this does not find it.
    pub client_name: Option<String>,
    /// How many rows at most, in the order of `sort` and `order`, from 1 to 1000. A thousand by
    /// default. 0 reads as 1, and more than 1000 as 1000. The answer says the number it used in
    /// `limit`.
    #[param(example = 100)]
    pub limit: Option<usize>,
    /// What the rows are sorted by: `time`, when the query arrived, or `duration`, how long the
    /// answer took. `time` by default. Rows of equal duration are sorted by time, in the same
    /// direction.
    #[param(value_type = Option<QuerySort>)]
    pub sort: Option<String>,
    /// Which way the rows run: `desc`, the newest or the slowest first, or `asc`, the oldest or
    /// the fastest first. `desc` by default.
    #[param(value_type = Option<QueryOrder>)]
    pub order: Option<String>,
    /// Walk on to the next page, in the order of `sort` and `order`: the `before` of the answer
    /// before, sent back as it came. Newest first, that is the older rows. It holds the place that
    /// the walk reached and the newest row it can give, so a row written since is left to
    /// `after`, and each row comes once. A cursor of another `sort` or `order` is refused
    /// (`bad-cursor`). Not with `after`.
    #[param(example = "v1.1789137500000.120.130")]
    pub before: Option<String>,
    /// Read the rows written since: the `after` of the answer before, sent back as it came. A row
    /// that the server wrote late comes here whatever its `at`. It reads under any `sort` and
    /// `order`, and its rows come in that order. Not with `before`.
    pub after: Option<String>,
}

/// One row of the query log, as the API answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Query {
    /// The identifier of the row. The server gives a larger one to each row it writes, and never
    /// gives one twice.
    pub id: i64,
    /// When the query arrived, in milliseconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixMillis,
    /// Absent for a row written with `store_clients` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// What `clients.toml` calls the client that asked, or `default` when it names none.
    /// Absent for a row written with `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// The group whose policy the client ran under, and `default` where no group claims the
    /// client. Present on every query and update, blocked or not. Absent for a row written with
    /// `store_clients` off, and for a row an older build wrote. A group of one machine is that
    /// machine's name, so `redact` of `client` clears it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_group: Option<String>,
    /// The machine that relayed the query, where a load balancer or a proxy named the client in
    /// `client`. Absent for a query that came from its client, for a row written with
    /// `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The name asked for, or for an update the zone, in lower case: the letters A to Z are
    /// folded, and a byte outside ASCII stays as its escape, such as `\195`. A row of this build
    /// or of an earlier release holds it so. Absent for a row written with `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The record type asked for, as its number: 1 is A, 28 is AAAA, 15 is MX.
    pub qtype: u16,
    /// The response code answered: 0 is NOERROR, 2 is SERVFAIL, 3 is NXDOMAIN.
    pub rcode: u16,
    /// How many records the answer carried.
    pub answers: u32,
    /// How long this server took, in microseconds, from arrival to answer.
    pub elapsed_us: u64,
    /// `cache`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` or `blocked`.
    pub source: QuerySource,
    /// Whether the blocking policy ran for this query. `applied` covers a query it ran for,
    /// whether or not a rule matched. `bypassed` is a client in `bypass`, which the policy
    /// skipped entirely. `disabled` is the switch that turns blocking off for a while.
    /// `group-off` is a group that tests nothing. `block_group`, `block_list` and `block_rule`
    /// can be absent under `applied` too, from a query no rule matched, from an operator's own
    /// entry, or from a privacy setting. `block_origin` is absent only for a query no rule
    /// matched, and for a row a build before this column wrote.
    pub policy: QueryPolicy,
    /// Which upstream answered a forwarded or a recursed query: the address and port of the server
    /// whose reply the client got, such as `9.9.9.9:853`, a failure code included, or its name and
    /// port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5 proxy
    /// reaches by its name. For a recursed
    /// query it is the server whose reply ended the walk, not one that referred the walk on. Absent
    /// where no upstream replied, for an answer this server gave from its cache or its zones, for
    /// a failure that this server wrote, for a walk with more steps than its path keeps, for a row
    /// written with `store_names` off, and for a row an older build wrote.
    /// It follows `store_names`, because the servers of a `[[forward]]` name the suffix that the
    /// name is under, and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Which group's policy applied to a blocked query, and `default` where no group claims
    /// the client. On a row that migration 11 or later wrote, it repeats `client_group`. An older blocked row has this and no `client_group`. Absent where the operator asked not to store which machine asked, because a
    /// group of one machine is that machine's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_group: Option<String>,
    /// Which kind of rule blocked it: `source` for a list, `baseline` for a top-level entry of
    /// `blocking.toml`, `group` for an entry of the client's own group, `regex` for a pattern
    /// rule. Two more name no rule at all: `canary` for the Firefox canary domain and
    /// `private-relay` for a Private Relay start-up name. Both carry no list and no rule, because
    /// this server answers those names itself.
    /// Absent for a query nothing blocked, and for a row a build before this column wrote.
    /// Neither privacy setting clears it. The four rule words name a kind of rule rather than a
    /// machine or a name. `canary` and `private-relay` do name their names, because each built-in
    /// rule has one. They stay anyway, because every Firefox and every Apple device asks those
    /// names on every network it joins. A source id can be any name, so the word is its own column
    /// rather than a value in `block_list`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub block_origin: Option<QueryBlockOrigin>,
    /// The source that holds the rule that blocked it. Absent for an operator's own entry and
    /// for a pattern rule, because neither belongs to a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`, or the pattern where a
    /// pattern rule blocked it. A rule is a name, so it is absent for a row written with
    /// `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_rule: Option<String>,
    /// Which name matched, where that is not the name in the question. A query for one name can
    /// come back as an alias chain that ends at a blocked name, and this says which name that was.
    /// Absent for a query the question's own name blocked, and for a row written with `store_names`
    /// off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_name: Option<String>,
    /// The alias chain the block sits in: the names of it, the question's name first. It is a
    /// list here, because the column holds a list. A block that a name of a chain caused carries
    /// this beside `block_name`. Absent where the question's own name blocked the query, absent
    /// for a row written with `store_names` off, and absent for a chain too long for the column.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<String>>,
    /// The Extended DNS Error codes the client received, as numbers in the order they went out:
    /// 6 is DNSSEC Bogus, 15 is Blocked, 20 is Not Authoritative. Empty for an answer that
    /// carried none, and for a query with no OPT record. Absent for a row a build before this
    /// field wrote, because that build did not record the codes it sent. The text of each code
    /// is not kept. Neither privacy setting clears the numbers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_errors: Option<Vec<u16>>,
    /// What kind of request the row records: `query` for a question, `update` for a dynamic
    /// update. An update names the zone it changes in `name`, with `qtype` 6, and the code of its
    /// answer. `source` is `local` for it, and `policy` means nothing for it. Every row a build
    /// before this field wrote is a `query`. Neither privacy setting clears it.
    pub kind: QueryKind,
    /// The path of the answer: each exchange that forwarding or recursion had with a server for
    /// this query, in the order they started, and how many steps were left out. A query that
    /// coalesced with another holds the path of the one resolution that answered both. A stale
    /// answer that went out because its refresh failed holds the path of that refresh. A stale
    /// answer that went out while its refresh still ran, one whose refresh did not start, and one
    /// held after a failure have none. Absent where no resolution sent anything, such as an
    /// answer from the cache or from a zone of this server, for a row written
    /// with `store_names` off, and for a row an older build wrote. It follows `store_names`,
    /// because its steps name the zones that a walk crossed and the servers of a `[[forward]]`,
    /// and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<QueryPath>,
    /// The transport that the query or the update came over: `udp`, `tcp`, `tls` (DNS over TLS),
    /// `https` (DNS over HTTPS on HTTP/2 or HTTP/1.1, `doh.sock` included), `quic` (DNS over QUIC)
    /// or `h3` (DNS over HTTPS on HTTP/3). A row over HTTP/3 that a build that counted HTTP/3 as
    /// `https` wrote says `https`. Absent for a row written with `store_clients` off, and for a row
    /// that a build that wrote no transport wrote. It follows `store_clients`, because on a network
    /// with one client of DNS over HTTPS it names that machine, and the redaction of `client`
    /// clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<QueryTransport>,
    /// Whether the response that the client got has the AA bit. A zone of this server sets it,
    /// also where an alias in the zone leads to a name outside it that an upstream answered:
    /// such a row is `forwarded` or `recursed` and still has the bit. `false` for an answer from
    /// the cache or from upstream alone, for a failure or a refusal that this server wrote, and
    /// for an update. Absent for a row an older build wrote. Neither privacy setting clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative: Option<bool>,
}

/// The transport that a query came over, as the `transport` of a row of the query log holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum QueryTransport {
    /// DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114).
    #[serde(rename = "h3")]
    Http3,
}

impl From<tadoru_core::Transport> for QueryTransport {
    /// With no catch-all, so a transport that the server adds fails to compile here until the
    /// schema has a word for it.
    fn from(transport: tadoru_core::Transport) -> Self {
        match transport {
            tadoru_core::Transport::Udp => Self::Udp,
            tadoru_core::Transport::Tcp => Self::Tcp,
            tadoru_core::Transport::Tls => Self::Tls,
            tadoru_core::Transport::Https => Self::Https,
            tadoru_core::Transport::Quic => Self::Quic,
            tadoru_core::Transport::Http3 => Self::Http3,
        }
    }
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Queries {
    /// The rows, in the order of `sort` and `order`. One answer reads 65 536 rows of the log at
    /// most, so it can hold fewer rows than `limit`, or none, and still carry `before`.
    pub rows: Vec<Query>,
    /// How many rows were dropped inside the interval asked for.
    ///
    /// Not zero means the answer is incomplete, and by how much. A log with gaps
    /// and no way to know is worse than one that says how many rows it lost.
    pub dropped_in_range: u64,
    /// Send this as `before`, with the same `sort` and `order`, for the next page: the next older
    /// one newest first. Absent where the walk reached its end, and in the answer of an `after`
    /// read, which keeps the `before` it had. Present where the walk stopped at the rows that one
    /// answer reads, with no row or a few.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "v1.1789137428125.99.130")]
    pub before: Option<String>,
    /// Send this as `after` to read the rows written since this answer. On a `before` read, it is
    /// the `after` of the first page of the walk, so a client that polls keeps the `after` of its
    /// own last poll rather than take this one.
    #[schema(example = "v1.130")]
    pub after: String,
    /// Whether the log held no row past `after` at this read, so a poll with `after` has nothing
    /// more to read yet. `false` means more rows wait: ask again with `after` at once. An `after`
    /// read that stopped at the rows that one answer reads answers `false`, though it can hold no
    /// row. On a `before` read, it says so of the `after` of the first page of the walk.
    pub caught_up: bool,
    /// The most rows that this answer holds, from 1 to 1000: the `limit` asked for, as the
    /// server read it.
    pub limit: usize,
    /// What the rows are sorted by, as the server read `sort`.
    #[schema(value_type = QuerySort)]
    pub sort: String,
    /// Which way the rows run, as the server read `order`.
    #[schema(value_type = QueryOrder)]
    pub order: String,
    /// How many rows this answer passed over because this build cannot read them, such as a row
    /// that a newer build wrote. The cursors still move past them. Not zero means the rows are
    /// incomplete, and by how much.
    pub unreadable: u64,
}

/// What was asked, and answered, between two moments, a page at a time.
///
/// A first read sends no cursor and gets the newest rows. Send the `before` of an answer for the
/// next older page, and its `after` to poll for the rows written since. Each row comes once
/// across the pages of one walk. A cursor carries no filter: change a filter, and an old cursor
/// reads the new filter from its place.
///
/// `sort` and `order` give another order, such as the slowest answers first with
/// `sort=duration`. A `before` walks on in the order it was made in, so send it back with the
/// same `sort` and `order`. An `after` reads the rows written since under any order.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/queries",
    tag = "query log",
    params(Range),
    responses(
        (status = 200, body = Queries, description = "The rows, in the order of `sort` and `order`", example = json!({"rows": [{"id": 99, "at": 1789137428125_i64, "client": "192.0.2.10", "name": "example.com.", "qtype": 1, "rcode": 0, "answers": 2, "elapsed_us": 14213, "source": "forwarded", "policy": "applied", "extended_errors": [], "kind": "query"}], "dropped_in_range": 0, "after": "v1.130", "caught_up": true, "limit": 100, "sort": "time", "order": "desc", "unreadable": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range, a filter, a `sort` or an `order` this cannot read, with what it takes, `subtree` without `name` or with the root, a `name_contains` that is empty, longer than 255 characters, or holds a space, a control character or a letter outside ASCII, a cursor that is not one of this server or is of another `sort` or `order` (`bad-cursor`), or both `before` and `after`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second (`busy`), with `Retry-After: 1`. Two reads at once hold a place: a read with no cursor that has any filter, or `sort=duration`; every read with `before`; and a read with `after` that has any filter, a `from` above 0, or a `to` below 9223372036854775807. A read with `after`, no filter, no `from` above 0 and no lower `to` takes no place in either `sort`"),
    ),
)]
async fn queries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<Range>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    // Every role reads the log, including `viewer`. That is what `viewer` is for.
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read at all, such as `before` sent twice or a `limit` that is not a
    // number, is a problem document too, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "each parameter of the query log comes once, and from, to and limit are numbers",
        )
        .into_response();
    };

    let Some(store) = state.queries.clone() else {
        return Problem::unavailable(NOTHING_TO_READ).into_response();
    };

    // No upper end where `to` is left out. A default of now, from the clock of this server, drops a
    // row of the current second, and a row whose `at` is ahead of that clock, from the first read
    // and then from every poll, which moves past its `id`. Found by review.
    let to = asked.to.map_or(i64::MAX, UnixMillis::value);
    let from = asked.from.map_or(0, UnixMillis::value);
    if from > to {
        return Problem::bad_request(format!("{from} is after {to}, so that range holds nothing"))
            .into_response();
    }
    let filter = match query_filter::filter_of(&asked) {
        Ok(filter) => filter,
        Err(problem) => return problem.into_response(),
    };
    let order = match query_cursor::order_of(asked.sort.as_deref(), asked.order.as_deref()) {
        Ok(order) => order,
        Err(problem) => return problem.into_response(),
    };
    let cursor =
        match query_cursor::cursor_of(asked.before.as_deref(), asked.after.as_deref(), order) {
            Ok(cursor) => cursor,
            Err(problem) => return problem.into_response(),
        };
    // The reader reads 0 as 1 and caps the rest at its most.
    let limit = asked.limit.unwrap_or(query_log::MAX_PAGE);
    // A read that `Filter::scans` names can read up to the bound of a page in rows that it does
    // not give. [`crate::SCANNING_AT_ONCE`] run at once. One that finds no place free waits in
    // turn for [`crate::SCANNING_WAIT`], then answers 429. The permit goes into the read and ends
    // with it, so a caller that goes away holds it until its page is read, one page at most.
    let scanning = if filter.scans(from, to, order, cursor) {
        match std::sync::Arc::clone(&state.scanning).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                tracing::debug!(target: "api::routes", "a read of the query log waits for a place");
                let taking = std::sync::Arc::clone(&state.scanning).acquire_owned();
                match tokio::time::timeout(crate::SCANNING_WAIT, taking).await {
                    Ok(Ok(permit)) => Some(permit),
                    _ => return scanning_busy(),
                }
            }
        }
    } else {
        None
    };

    // On a blocking thread, and through the read-only connection: a month of
    // history is a slow query and it must not stall ingestion.
    let read = tokio::task::spawn_blocking(move || {
        let _scanning = scanning;
        store
            .reader()?
            .sorted(from, to, &filter, order, cursor, limit)
    })
    .await;

    match read {
        Ok(Ok(page)) => Json(Queries {
            rows: page
                .rows
                .into_iter()
                .map(|query_log::Logged { id, row }| Query {
                    id,
                    at: UnixMillis::new(row.at),
                    client: row.client.map(|address| address.to_string()),
                    client_name: row.client_name,
                    client_group: row.client_group,
                    via: row.via.map(|address| address.to_string()),
                    name: row.name,
                    qtype: row.qtype,
                    rcode: row.rcode,
                    answers: row.answers,
                    elapsed_us: row.elapsed_us,
                    source: QuerySource::from(row.source),
                    policy: QueryPolicy::from(row.policy),
                    upstream: row.upstream,
                    block_group: row.block_group,
                    block_origin: row.block_origin.map(QueryBlockOrigin::from),
                    block_list: row.block_list,
                    block_rule: row.block_rule,
                    block_name: row.block_name,
                    // The column holds the list as JSON text, and this answer holds it as a
                    // list: a client that had to parse a string out of a parsed answer would be
                    // parsing JSON twice. Text that does not read as a list of names answers
                    // `None` rather than a row nobody can read, which nothing this server writes
                    // produces. Found by review.
                    chain: row
                        .chain
                        .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok()),
                    extended_errors: row.extended_errors,
                    kind: QueryKind::from(row.kind),
                    // An object here, for the reason `chain` gives, and absent where the text does
                    // not read.
                    path: row.path.as_deref().and_then(query_path::path_of),
                    transport: row.transport.map(QueryTransport::from),
                    authoritative: row.authoritative,
                })
                .collect(),
            dropped_in_range: page.dropped_in_range,
            before: page.before.map(query_cursor::before_text),
            after: query_cursor::after_text(page.after),
            caught_up: page.caught_up,
            limit: page.limit,
            sort: query_cursor::sort_word(order.sort).to_string(),
            order: query_cursor::direction_word(order.direction).to_string(),
            unreadable: page.unreadable,
        })
        .into_response(),
        // The cursor's order was checked above, and `state` checks it again. Its refusal is the
        // same 400.
        Ok(Err(state::StoreError::Refused { problem })) => {
            query_cursor::refused(&problem).into_response()
        }
        Ok(Err(error)) => {
            Problem::query_log("The query log could not be read", NOTHING_TO_READ, &error)
                .into_response()
        }
        Err(error) => Problem::storage(
            "The query log could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// What a redaction asks for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Redact {
    /// Which column to clear: `name` or `client`.
    pub column: String,
    /// Also drop the aggregates built from that column. Off by default.
    ///
    /// A cleared row and a kept top list leave the value readable in the list. Somebody
    /// asking for a value to be gone means the list too.
    ///
    /// A redaction of `client`, with or without `purge`, keeps the `devices` and `transports`
    /// counts of `GET /api/stats/hourly`. A count names no address, so the counts of an hour stay
    /// right. But on a network with one client of DNS over HTTPS, the `https` count of an hour
    /// still says when that machine asked, and how much.
    #[serde(default)]
    pub purge: bool,
}

/// What a redaction did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Redacted {
    /// Which column was cleared: `name` or `client`.
    pub column: QueryColumn,
    /// How many rows changed.
    pub rows: usize,
    /// What is left that carries the value, which is zero unless something was
    /// written while this ran.
    pub still_carried: u64,
}

/// Clear a column in the rows already written.
///
/// Turning a privacy setting off stops new rows carrying a value.
/// This clears the rows that are already there. It is written
/// down in the query log's own record, because clearing a column is a thing somebody
/// did.
///
/// First it measures what it can write, about the size of the rows of the log and of the index of
/// the column, and refuses with 507 `no-room` where the disk does not hold that: nothing is
/// cleared, and the detail names both figures.
///
/// A redaction of `client` keeps the counts of each hour first, by the privacy settings. Before
/// the query log has read them it answers 503 `privacy-not-read`, and clears and records nothing.
/// A running server reads them before it serves the API, so it does not send this answer: it is
/// a guard.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    post,
    path = "/api/queries/redact",
    tag = "query log",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = Redact, example = json!({"column": "client", "purge": false})),
    responses(
        (status = 200, body = Redacted, description = "The column is clear", example = json!({"column": "client", "rows": 2, "still_carried": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A column this build does not know"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change anything, or a session cookie without its forgery token"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "Too little free space for what the redaction can write, on the disk of the query log or of its temporary files (`no-room`). Nothing was cleared, and the detail names both figures"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still opening its database (`query-log-starting`), or it has not read the privacy settings yet, which a redaction of `client` needs (`privacy-not-read`). That last one cleared nothing and recorded nothing. A running server reads the settings before it serves the API, so it does not send this answer: it is a guard"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn redact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A change to what is stored, so it needs a role that changes things. Not the administrator
    // role: removing data is what an operator does with the log they are responsible for.
    let caller = match auth::writer(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: Redact = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let Some(column) = query_log::Column::from_label(&asked.column) else {
        return Problem::bad_request(format!(
            "{:?} is not a column this server can clear. It is name or client",
            asked.column
        ))
        .into_response();
    };
    let (Some(log), Some(store)) = (state.query_log.clone(), state.queries.clone()) else {
        return Problem::unavailable(NOTHING_TO_CLEAR).into_response();
    };

    let who = caller.name.clone();
    let purge = asked.purge;
    let at = UnixMillis::new(now_seconds().saturating_mul(1000));
    // On a blocking thread: this waits for the writer thread to reach the request,
    // and the writer is finishing whatever batch it holds.
    let clearing = tokio::task::spawn_blocking(move || {
        let rows = log.redact(column, purge, &who, at)?;
        let still_carried = store.carrying(column)?;
        Ok::<(usize, u64), state::StoreError>((rows, still_carried))
    });

    // The same honest answer a slow configuration change gets. Giving up on the
    // wait does not cancel the clearing, so this says the outcome is unknown rather
    // than that it failed. Found by review.
    let done = match tokio::time::timeout(WRITE_TIMEOUT, clearing).await {
        Ok(done) => done,
        Err(_) => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "still-clearing",
                "The column may still be being cleared",
                format!(
                    "the query log's writer has held this for {} seconds. Read \
                     /api/queries to see whether the column is clear",
                    WRITE_TIMEOUT.as_secs()
                ),
            )
            .into_response();
        }
    };

    match done {
        Ok(Ok((rows, still_carried))) => {
            tracing::warn!(
                target: "api::routes",
                by = %caller.name,
                column = column.label(),
                rows,
                purge,
                "cleared a column in the query log"
            );
            Json(Redacted {
                column: QueryColumn::from(column),
                rows,
                still_carried,
            })
            .into_response()
        }
        // The fold of a redaction of `client` needs the privacy switches, which the first reload
        // of the configuration gives. It refused before it wrote anything. The
        // server serves the API only after that reload, so this answer is a guard.
        Ok(Err(state::StoreError::PrivacyNotRead)) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "privacy-not-read",
            "The privacy settings are not read yet",
            "the query log has not read the privacy settings yet, and a redaction of client keeps \
             the counts of each hour by them first. Nothing was cleared. The server reads them \
             before it serves the API, so the configuration was not loaded: report this with the \
             server log",
        )
        .into_response(),
        Ok(Err(error)) => match no_room(&error) {
            Some(problem) => problem.into_response(),
            None => Problem::query_log("The column could not be cleared", NOTHING_TO_CLEAR, &error)
                .into_response(),
        },
        Err(error) => Problem::storage(
            "The column could not be cleared",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The 507 of a redaction that found too little room for what it can write, with both figures
/// and without the path of the file. `None` for any other error.
fn no_room(error: &state::StoreError) -> Option<Problem> {
    let detail = match error {
        state::StoreError::NoRoomToRedact {
            column,
            needed,
            free,
            ..
        } => format!(
            "a redaction of {column} can write up to {needed} bytes on the disk of the query \
             log, where {free} are free. Nothing was cleared. Free some space on that disk, and \
             ask again"
        ),
        state::StoreError::NoTempRoomToRedact {
            column,
            needed,
            free,
            ..
        } => format!(
            "a redaction of {column} can write up to {needed} bytes of temporary files in the \
             temporary directory of the query log, where {free} are free. Nothing was cleared. \
             Free some space there, or start the server with SQLITE_TMPDIR set to a directory \
             with room, and ask again"
        ),
        _ => return None,
    };
    Some(Problem::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "no-room",
        "There is not room to clear the column",
        detail,
    ))
}

/// The 429 of a read that `Filter::scans` names and that got no place within
/// [`crate::SCANNING_WAIT`]. It promises nothing of the next try: others can wait before it.
fn scanning_busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        format!(
            "{} reads of the query log that its indexes do not answer alone run at once, and \
             this read got no place within 1 second. Try again in a second",
            crate::SCANNING_AT_ONCE
        ),
    )
    .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

/// What the query log routes say when the log is not running: there is no log in this build, or
/// its database did not open.
const NOTHING_TO_READ: &str = "the query log is not running, so there is nothing to read. Its \
                               database could not be opened, and the log says why";
const NOTHING_TO_CLEAR: &str = "the query log is not running, so there is nothing to clear";
const NOTHING_TO_AGGREGATE: &str = "the query log is not running, so there is nothing to \
                                    aggregate. Its database could not be opened, and the log \
                                    says why";

/// What a password change is asked for.
// Its `Debug` shows neither password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct NewPassword {
    /// The new password, at least 12 characters.
    pub password: String,
    /// The password being replaced. Required for your own password, and ignored for
    /// an administrator setting somebody else's.
    pub current: Option<String>,
}

impl std::fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewPassword")
            .field("password", &"<redacted>")
            .field("current", &self.current.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Set your own password. An administrator can set anybody's.
///
/// This is what makes an account somebody added able to log in. Changing your own takes
/// the password being replaced, always, so a borrowed session cannot lock its owner out.
/// An administrator setting somebody else's does not, because they are not proving that
/// they are that person.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    put,
    path = "/api/accounts/{account}/password",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "Whose password, by the account's identifier", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewPassword, example = json!({"password": "bob long passphrase"})),
    responses(
        (status = 204, description = "The password is changed and that account's sessions are over"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or the current password is wrong"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's password, without the role for it, or a session cookie without its forgery token"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A password too short to be one"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn set_password(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    client: crate::guard::Client,
    headers: HeaderMap,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: NewPassword = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    // By identifier, not by name: the caller's name could have been changed to
    // somebody else's old one, and the identifier is what does not move.
    let own = account.id == caller.id;
    if !own && !caller.role.may_manage_accounts() {
        return Problem::forbidden(format!(
            "{} is {} and setting somebody else's password needs {}",
            caller.name,
            caller.role.with_article(),
            Role::Admin.label()
        ))
        .into_response();
    }
    if asked.password.chars().count() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // Guessing the current password is guessing a password, so a change of one's own password
    // reserves an attempt: a wrong current password counts, and a change that lands clears the
    // count, as a login does. It checks before the wait and reserves after it, as a login does.
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        client.0,
        &format!("account {}", caller.id),
    );
    if own && let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }

    let auth = std::sync::Arc::clone(&state.auth);
    let secret = tadoru_core::Secret::new(asked.password);
    let current = asked.current.map(tadoru_core::Secret::new);
    let target = account.clone();
    let by = actor(&caller);
    let now = UnixSeconds::new(now_seconds());
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = if own {
        match state.attempts.allow(&keys) {
            Ok(attempt) => Some(attempt),
            Err(problem) => return problem.into_response(),
        }
    } else {
        None
    };
    let held = Held::of(charge);
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // Changing your own password needs the one being replaced, always. Otherwise
        // a borrowed session, or a token somebody left in a script, is enough to lock
        // its owner out of their own account.
        //
        // An account with no verifier cannot reach this: nothing can authenticate as
        // it, so its first password is an administrator's to set.
        let expected = if own {
            let Some(verifier) = target.verifier.as_deref() else {
                return Ok(Changed::Stored(state::Replaced::Moved));
            };
            let Some(current) = current else {
                return Ok(Changed::Stored(state::Replaced::Moved));
            };
            // A verifier this build cannot read is damage and not a wrong password, the
            // same as it is at login. Answering "that is not the password being replaced"
            // for it sends somebody to check a password that was never the problem.
            // Found by review.
            match tadoru_core::verify_password(&current, verifier) {
                Ok(true) => {}
                Ok(false) => return Ok(Changed::WrongCurrent),
                Err(problem) => return Err(Refusal::Damaged(problem.to_string())),
            }
            Some(verifier.to_string())
        } else {
            None
        };

        let verifier = match tadoru_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };

        // One transaction: the verifier, the sessions and the audit row. The verifier
        // it was checked against goes with it, so a change made while this was hashing
        // is not overwritten by a decision taken before that change. Both found by
        // review.
        let replaced = auth.set_password(&target.id, &verifier, expected.as_deref(), &by, now)?;
        Ok(Changed::Stored(replaced))
    })
    .await;

    match changed {
        Ok(Ok(Changed::Stored(state::Replaced::Applied))) => {
            if let Some(attempt) = attempt {
                attempt.succeeded();
            }
            tracing::info!(target: "api::routes", by = %caller.name, user = %account.name, "a password was set");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(Changed::Stored(state::Replaced::Missing))) => {
            no_such_account(&account.name).into_response()
        }
        Ok(Ok(Changed::Stored(state::Replaced::Moved))) => {
            if let Some(attempt) = attempt {
                attempt.failed();
            }
            not_the_password_being_replaced().into_response()
        }
        // A guess at the password, which the count of the account reads as a failed login.
        Ok(Ok(Changed::WrongCurrent)) => {
            if let Some(attempt) = attempt {
                attempt.failed();
            }
            let guessed = (account.id.as_str(), account.name.as_str());
            state.attempts.account_failed(Some(guessed));
            not_the_password_being_replaced().into_response()
        }
        Ok(Err(refusal)) => refusal.into_problem().into_response(),
        Err(error) => Problem::storage(
            "The password could not be changed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// A token, as the list shows it. Never the token itself.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenRow {
    /// The public half of the token, which is what a log records and what revoking
    /// one names. Never the secret half.
    pub id: String,
    /// What it is for, in the words whoever made it used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Which account it acts as, by identifier.
    pub account: String,
    /// When it was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
}

/// What a new token is asked for.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct NewToken {
    /// What it is for, in your words, at most 200 characters. Shown in the list, so
    /// that revoking the right one does not need a guess.
    pub label: Option<String>,
}

/// A new token, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Created {
    /// The public half, which is what the list shows and what revoking it names.
    pub id: String,
    /// The only copy that will ever exist. It is not stored and cannot be read
    /// again.
    pub token: String,
}

/// The tokens that act for you.
///
/// Role: any role for your own, and `admin` to see everybody's.
#[utoipa::path(
    get,
    path = "/api/tokens",
    tag = "tokens",
    responses(
        (status = 200, body = Vec<TokenRow>, description = "Your tokens, or every account's for an administrator, newest first", example = json!([{"id": "7a9282af6cc6", "label": "a dashboard", "account": "b470dfe3a6d01b92", "created_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn list_tokens(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, |store| store.tokens()).await {
        Ok(Ok(tokens)) => {
            // Yours, unless you are an administrator. A token is a credential, so
            // the list of somebody else's is not an operator's business.
            let rows: Vec<TokenRow> = tokens
                .into_iter()
                .filter(|token| token.kind == state::TokenKind::Api)
                .filter(|token| {
                    // By identifier. A name can be renamed, and a token belongs to
                    // the account rather than to whatever it is called today.
                    caller.role.may_manage_accounts()
                        || token.account.as_deref() == Some(caller.id.as_str())
                })
                .map(|token| TokenRow {
                    id: token.id,
                    label: token.label,
                    account: token.account.unwrap_or_default(),
                    created_at: token.created_at,
                })
                .collect();
            Json(rows).into_response()
        }
        Ok(Err(error)) => Problem::storage("The tokens could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make a token that acts for you.
///
/// Role: any role. The token acts as you, so it carries your role.
#[utoipa::path(
    post,
    path = "/api/tokens",
    tag = "tokens",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Option<NewToken>,
        description = "A label, or no body at all for a token with none",
        example = json!({"label": "a dashboard"}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a"})),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Writing the token failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A token that acts as you can do no more than you can, so making one is
    // self-service rather than a configuration change. A viewer's token reads.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // A body at all is optional here: a token with no label is a token. A body that is
    // there and unreadable is refused with a problem document rather than ignored, which
    // is what the optional extractor did. Found by review.
    let label = if body.is_empty() {
        None
    } else {
        match crate::problem::json_of::<NewToken>(&headers, &body) {
            Ok(asked) => asked.label,
            Err(problem) => return problem.into_response(),
        }
    };
    // Checked here, because past this the store refuses it and the caller sees a failure
    // that reads like a broken database. A label is for a person to recognise a token by,
    // and this is far past what anybody types. Found by review.
    if let Some(label) = &label
        && label.chars().count() > LABEL_LENGTH
    {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-label",
            "That label is too long",
            format!("a token's label is at most {LABEL_LENGTH} characters"),
        )
        .into_response();
    }

    // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
    // is 32 random bytes, so guessing it is not the threat, and a slow hash would
    // cost every request that presents it.
    let (presented, whole) = tadoru_core::Presented::generate();
    let token = state::Token {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label,
        account: Some(caller.id.clone()),
        created_at: UnixSeconds::new(now_seconds()),
        // Deliberately none. A token that expires breaks an automation at a moment
        // nobody chose, so rotation is an operator's decision.
        expires_at: None,
        spent_at: None,
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let written = {
        let token = token.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            auth.put_token(&token, Some(&by), UnixSeconds::new(now_seconds()))
        })
        .await
    };
    match written {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return Problem::store("Writing the token failed", &error).into_response();
        }
        Err(error) => {
            return Problem::storage("Writing the token failed", crate::problem::ended(&error))
                .into_response();
        }
    }

    tracing::info!(target: "api::routes", user = %caller.name, id = %presented.id, "an API token was created");
    Json(Created {
        id: presented.id,
        token: whole.expose().to_string(),
    })
    .into_response()
}

/// Revoke a token.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    delete,
    path = "/api/tokens/{token}",
    tag = "tokens",
    params(
        ("token" = String, Path, description = "The token's identifier, which is the part before the dot. Not the token itself", example = "7a9282af6cc6"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "It is gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's token, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such token"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn revoke_token(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Self-service, with the ownership check below. Revoking your own token is not
    // a configuration change, and somebody else's is refused whatever the role
    // says, unless it is an administrator.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked = id.clone();
    let token = match auth::read(&state, move |store| store.token(&asked)).await {
        Ok(Ok(Some(token))) => token,
        Ok(Ok(None)) => return Problem::not_found("there is no such token").into_response(),
        Ok(Err(error)) => {
            return Problem::storage("The token could not be read", error).into_response();
        }
        Err(problem) => return problem.into_response(),
    };
    if token.kind != state::TokenKind::Api {
        return Problem::not_found("there is no such token").into_response();
    }
    // Yours, or anybody's if you are an administrator.
    if !caller.role.may_manage_accounts() && token.account.as_deref() != Some(caller.id.as_str()) {
        return Problem::forbidden("that token is somebody else's").into_response();
    }

    let revoked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            auth.forget_token(&id, Some(&by), UnixSeconds::new(now_seconds()))
        })
        .await
    };
    match revoked {
        Ok(Ok(_)) => {
            tracing::info!(target: "api::routes", user = %caller.name, %id, "an API token was revoked");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(error)) => Problem::storage("The token could not be revoked", error).into_response(),
        Err(error) => Problem::storage(
            "The token could not be revoked",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The one answer every failed redemption gives.
fn refuse_setup() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know that token",
        "the setup token is the one in the state root, it works once, and it lasts \
         a day",
    )
}

/// One revision, as the history shows it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = Revision)]
pub struct RevisionRow {
    /// The number this change became. Numbers only ever go up, including for a
    /// rollback and for a change that was refused.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command that asked for it. A client whose change timed out with no key to
    /// retry with looks for this.
    pub command: String,
    /// What the change was, in words.
    pub summary: String,
    /// Where it came from: `api`, `filesystem`, `cluster`, `dynamic-update`, `acme`, `witness` or
    /// `expiry`. An expiry sweep makes no revision, so no row of the history has `expiry`.
    pub origin: RevisionOrigin,
    /// Who or what inside that origin. Absent for an origin with nobody behind it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Where it got to: `activated` for a change that is running, `failed` for one
    /// that was refused, and `staged` or `received` for one a crash interrupted.
    pub state: RevisionState,
    /// Why it was refused. Absent for a change that was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// When it was recorded, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// The entity tag of this revision, as a read of it carries in `ETag`, quotes and all: the
    /// value that `If-Match` takes. Absent for a change that made no generation, such as
    /// a refused one, and where the record does not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// `true` on the row of the revision that runs, and `false` on every other row. A rollback
    /// sends the `tag` of this row in `If-Match`. Where the running row is not on the page, no
    /// row of the page says `true`.
    pub running: bool,
    /// `true` where a rollback to this revision can find its content now: the row holds a record
    /// that names the revision, `generations/<revision>/` is on disk, the revision does not run,
    /// and the row does not say `failed`. A fact of the moment of the read, not a promise: a prune
    /// can delete the directory before the rollback, which then answers 422.
    pub restorable: bool,
    /// The files that the revision changed, and the settings of each, by name and with no value.
    /// A refused change has it too: what it tried to change. Absent for a row recorded before the
    /// ledger recorded what a revision changed, for a change refused before it built a set of files
    /// (such as a stale `If-Match`), and where the server could not record it, which it logs as a
    /// warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub changed: Option<config::changes::Changes>,
}

/// What `GET /api/revisions` asks for: one page of the history.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RevisionPage {
    /// List the rows with a smaller revision than this one. The next page takes the smallest
    /// `revision` of the page before. Absent, the page starts at the newest row.
    #[param(value_type = Option<u64>, example = 38)]
    pub before: Option<String>,
    /// The most rows the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
}

impl RevisionPage {
    /// The rows of a page when the request names no `limit`.
    const DEFAULT: usize = 200;
    /// The most rows a page holds.
    const MOST: usize = 1000;

    /// The page as numbers, or the problem that a parameter which does not read answers. Each
    /// parameter is taken as text and read here, so a bad one answers a problem document and not
    /// the plain text 400 of the extractor.
    fn read(&self) -> Result<(Option<u64>, usize), Problem> {
        let before = match self.before.as_deref() {
            None => None,
            Some(text) => Some(text.parse::<u64>().map_err(|_| {
                Problem::bad_request(format!("before: {text:?} is not a revision"))
            })?),
        };
        let limit = match self.limit.as_deref() {
            None => Self::DEFAULT,
            Some(text) => text
                .parse::<usize>()
                .map_err(|_| Problem::bad_request(format!("limit: {text:?} is not a number")))?,
        };
        if !(1..=Self::MOST).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {}",
                Self::MOST
            )));
        }
        Ok((before, limit))
    }
}

/// The generation history, newest first, one page at a time.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/revisions",
    tag = "revisions",
    params(RevisionPage),
    responses(
        (status = 200, body = Vec<RevisionRow>, description = "One page of the history, newest first. A refused change is here too, with the reason. An empty array is the end of the history", example = json!([{"revision": 2, "command": "api:2644e6b680cedf4d73fba923", "summary": "set max_retries to 4 in server.toml", "origin": "api", "actor": "alice", "state": "activated", "at": 1789137416, "tag": "\"2.4f1c09a2be57d3e8106fa9c4d2b0e771\"", "running": true, "restorable": false, "changed": {"files": [{"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}]}}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`before` is not a revision, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the history failed, or the listing of the kept configurations did not read (`storage`). A listing that fails is never a page where every row reads `restorable` false"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn revisions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<RevisionPage>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    // A query that does not read at all, such as `limit` sent twice, is a problem document too,
    // and it comes after the credentials, as every other bad page does.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, a revision, and `limit`, a number, each once",
        )
        .into_response();
    };
    let (before, limit) = match asked.read() {
        Ok(page) => page,
        Err(problem) => return problem.into_response(),
    };
    // On a blocking thread, because SQLite is synchronous and a transaction must
    // never span an `await`.
    // The tag of each row reads its record, so it is made on the same thread. The listing of the
    // kept directories comes after the rows, once for the page, so a prune in between reads as
    // what a rollback would find.
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || {
        let rows = config.revisions(before, limit).map(|rows| {
            rows.into_iter()
                // A record that names a file under a name the walk skips is one a rollback
                // refuses, so the row is not restorable.
                // A row that failed is read after the rows, so a refusal that this process could
                // not write before the check reads false. One after it reads true for this answer,
                // and the rollback, under the lock, refuses it (`ConfigManager::row_failed`).
                .map(|row| {
                    let reached = config::holds_record(&row)
                        && config::skipped_record_refusal(&row).is_none()
                        && !config.row_failed(&row);
                    (config::record_tag_of(&row), reached, row)
                })
                .collect::<Vec<_>>()
        });
        rows.map(|rows| (rows, config.kept()))
    })
    .await;
    // Read after the rows: a change that lands in between runs a revision that is not on the
    // page, so no row says `running`, rather than an older row that no longer runs.
    let running = state.live.revision();

    match read {
        Ok(Ok((_, Err(error)))) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The kept configurations could not be listed",
            error.to_string(),
        )
        .into_response(),
        Ok(Ok((rows, Ok(kept)))) => {
            // `revisions` reads the rows with a revision alone, so `filter_map` drops nothing.
            let history: Vec<RevisionRow> = rows
                .into_iter()
                .filter_map(|(tag, recorded, row)| {
                    let revision = row.revision?.value();
                    let restorable =
                        recorded && kept.binary_search(&revision).is_ok() && revision != running;
                    let changed = changed_of(&row);
                    Some(RevisionRow {
                        tag: tag.as_ref().map(crate::entity_tag::header),
                        revision: Revision::new(revision),
                        command: row.id.to_string(),
                        summary: row.summary,
                        origin: RevisionOrigin::from(&row.origin),
                        actor: row.origin.actor().map(ToString::to_string),
                        state: RevisionState::from(row.state),
                        problem: row.problem,
                        at: row.received_at,
                        running: revision == running,
                        restorable,
                        changed,
                    })
                })
                .collect();
            Json(history).into_response()
        }
        Ok(Err(error)) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The history could not be read",
            error.to_string(),
        )
        .into_response(),
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The history could not be read",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
    }
}

/// What the row of a command says that it changed. A text that does not read gives none, with a
/// warning, so one row does not fail the page.
fn changed_of(row: &state::Recorded) -> Option<config::changes::Changes> {
    let text = row.changes.as_deref()?;
    match config::changes::Changes::from_text(text) {
        Ok(changes) => Some(changes),
        Err(error) => {
            tracing::warn!(
                target: "api::routes",
                command = %row.id,
                error = %error.logged(),
                "what a revision changed does not read, so its row says nothing"
            );
            None
        }
    }
}

/// Put an older revision's content back, as a new revision.
///
/// The revisions that a rollback reaches are the rows of `GET /api/revisions` that read
/// `restorable`: a revision whose record and configuration are kept, that does not run, and whose
/// change did not fail. A row that says `failed` is refused, and so is a row whose refusal the
/// server could not write, which still says `staged`.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    post,
    path = "/api/revisions/{revision}/rollback",
    tag = "revisions",
    params(
        ("revision" = u64, Path, description = "The revision whose content to restore", example = 4),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the new revision it became", example = json!({"revision": 5, "command": "api:6c11a254b8879d46b4680d06"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, a key that names a change of the records of a zone, or a rollback that changes the files of a frozen primary zone (`zone-frozen`). A request with a key that was refused goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The revision is not one to go back to (`invalid-configuration`), and the `detail` says why: `revision N failed, so a rollback cannot reach it` for a row that says `failed`, or that still says `staged` because the server could not write its refusal, `revision N is already running`, `there is no revision N in the command log` for a revision with no record, a revision that an older build recorded with a file under a name that the walk of the config root skips (`Revision N was recorded with the file`, whose `file` is `generations/N/<path>` and whose `setting` is `generation`), or a directory of its configuration that is gone or does not match its record. A rollback that changes a stub zone which holds the journal of a primary zone, or turns it into a primary, is refused too, its deletion first being the way out: `this stub holds the journal of a primary zone, and this rollback changes it`, whose `file` is the directory of the zone in the configuration root and whose `setting` is `zones`, whether or not that journal ends in a freeze. A rollback to a revision whose `zone.toml` turns `record_expiry` on is refused where the zone, with the changes of its journal, holds an expiry time at or before now (`expiry-past-on`, `setting` `record_expiry`, the records in `detail`), and while the clock gate does not trust the clock (`invalid-configuration`, the same `setting`). A rollback that turns the key off is never refused for its expiry times. A rollback to files whose every NS record of the apex has an expiry time, which a build before that rule took, is refused (`apex-ns-expiry`, `setting` `zones`, the file `records.zone`). The `file` names the directory of the revision, relative to the state root (`generations/N`) for a row that says `failed`, or the configuration root for one that runs, and for the first three the `setting` is `payload`. The refused rollback is a revision of its own, which says `failed`", example = json!({"type": "/problems/invalid-configuration", "title": "The configuration would not be valid", "status": 422, "detail": "revision 4 failed, so a rollback cannot reach it", "file": "generations/4", "setting": "payload"})),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn rollback(
    State(state): State<ApiState>,
    Path(revision): Path<u64>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    // No stronger role than a write. A rollback restores the configuration files of
    // an older revision, and every one of those is a file an operator can change one
    // setting at a time. The one exception is what an admin alone gives in `blocking.toml`
    // and `node.toml`: `change_on` judges the grants of a rollback by
    // the record of its revision, so an operator's rollback to a revision that held one is
    // refused with `needs-admin`.
    //
    // It used to need the role that changes who exists, because `users.toml` was one of the files
    // it restored: rolling back was a way to restore somebody's old role, or their old password
    // verifier, without the role for either. Accounts left the configuration, so that whole class
    // of escalation went with them. Two earlier attempts at guarding it, one comparing the
    // revisions outside the write lock, are both gone.

    // The payload is the number in the path, so nothing of the body reaches the write.
    let payload = Payload::Rollback { to: revision };
    apply(&state, &headers, payload, &caller, None).await
}

/// What a change answers with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Applied {
    /// The revision the change became.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The identifier it was recorded under, so a client can ask about it.
    pub command: String,
    /// What the rows already written still carry. Present for a change that turned a
    /// privacy setting off.
    ///
    /// Turning `store_names` off stops new rows carrying the name. It does not erase
    /// the ones already there, so this field names what is left.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub still_stored: Vec<StillStored>,
    /// The settings of `node.toml` whose change waits for a restart, as they stand when the answer
    /// is made, in the order of its rules. Absent while none waits. Another change can land
    /// between this one and the answer, so the list is of the revision that runs then, and not of
    /// this change alone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for_restart: Vec<String>,
}

/// The settings of `node` whose change waits for a restart, against what the process serves.
/// Empty where nothing handed the API what it serves, as in a state built by hand.
pub(crate) fn waits_for_restart(state: &ApiState, node: &config::Node) -> Vec<String> {
    let Some(serving) = &state.serving else {
        return Vec::new();
    };
    node.waits_for_restart(&serving.load())
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// A value the log still holds after the setting that writes it was turned off.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StillStored {
    /// `name` or `client`. `name` covers the name asked for, the rule and the name that matched,
    /// the alias chain, the upstream that answered, and the path of the answer. `client` covers
    /// the address, the client's name, the relay and the group.
    pub column: QueryColumn,
    /// How many rows still carry it. Absent where the count is not known: the query log is
    /// still opening, it is off, or the count failed. Absent is not zero. A column nobody can count is still a column with
    /// something in it.
    // Found by review, which was right that reporting zero for "we do not know" is the
    // one answer nobody can act on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// What to call to clear them. Keeping them is the default, and this is the
    /// other choice.
    pub clear_with: String,
}

/// The body of `PATCH /api/server`: the settings of `server.toml`, with each key of `[zones]` by
/// its dotted name, such as `zones.default_ttl`, and no `zones` object.
///
/// Its own schema, made from the schema of the file, because the route sends a body one setting at
/// a time and refuses a table sent whole. The schema of the file named a `zones` object and
/// forbade any other key, so a client built from it sent the one body that is refused. Review
/// found it.
pub(crate) struct ServerPatch;

impl utoipa::PartialSchema for ServerPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <config::raw::Server as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/server`: the settings of `server.toml` to change, with \
                 each key of `[zones]` by its dotted name. A key that the body leaves out stays \
                 as it is, and a key sent as `null` goes back to its default. `forward` and \
                 `negative_trust_anchor` take the whole list and replace every block of it: the \
                 comment lines above each block stay by place, and those inside a block are \
                 lost. A list equal to the one that runs changes nothing, and an empty list or \
                 `null` takes every block out. `zones.transfer.allow` takes the rules of zone \
                 transfers the same way, as `[[zones.transfer.allow]]` blocks after every other \
                 key of `[zones]`. The table `zones.transfer` is not sent by its own name.",
            ));
            object.properties.remove("zones");
            if let RefOr::T(Schema::Object(zones)) =
                <config::raw::ZoneDefaults as utoipa::PartialSchema>::schema()
            {
                for (key, value) in zones.properties {
                    let setting = format!("zones.{key}");
                    // A table that holds a list of tables, `zones.transfer`, goes by the list, as
                    // a body sends it: this body takes no table.
                    let path = std::path::Path::new(config::server::FILE);
                    if let Some(array) = config::rules::array_inside(path, &setting) {
                        let inner = array.setting.rsplit('.').next().unwrap_or(array.setting);
                        if let RefOr::T(Schema::Object(table)) =
                            <config::raw::ZoneTransfer as utoipa::PartialSchema>::schema()
                            && let Some(list) = table.properties.get(inner)
                        {
                            object
                                .properties
                                .insert(array.setting.to_string(), list.clone());
                        }
                        continue;
                    }
                    object.properties.insert(setting, value);
                }
            }
        }
        file
    }
}

impl utoipa::ToSchema for ServerPatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <config::raw::Server as utoipa::ToSchema>::schemas(schemas);
    }
}

/// Turn a JSON body into one `Set` per setting it names, and apply them together.
///
/// A batch, so several settings become one revision: a client that changes two
/// things asked for one change, and half of it applying is a state nobody asked
/// for.
///
/// The payload comes from the body and the file alone. Whether the generation holds the file is the
/// applier's to decide, under its lock, so two writers that race see one outcome.
///
/// `keep` is the charge of the body. The payload is a copy of the body, so the write keeps the
/// charge until it ends, also past a `503 still-writing`.
pub(crate) async fn patch_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &str,
    caller: &auth::Caller,
    turned_off: Vec<query_log::Column>,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match settings_payload(headers, file.path(), body) {
        Ok(payload) => apply_and_say(state, headers, payload, caller, turned_off, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `Set` of each setting of a JSON object in `body`, for `file`, and the `Unset` of each one
/// sent as `null`: one, or a `Batch` of them. A `null` inside an array is refused with the rest of
/// what the body cannot carry. The refusals are the answers of `patch_file`.
///
/// Public for the fuzz target `settings_body` alone: a pure function of the headers, the file and
/// the body, which reads no state, so the target and `tests/regressions.rs` call it as the routes
/// do. Its rules are in `tests/support/settings_body.rs`.
pub fn settings_payload(headers: &HeaderMap, file: &str, body: &str) -> Result<Payload, Problem> {
    // The content type is checked here, not only the body. Every other route that
    // takes JSON checks it through this function, and these two declare the 415 it
    // gives. Parsing a body labelled TOML as JSON is the confusion that costs an
    // operator an hour. Found by review of a declared answer no code produced.
    let asked: serde_json::Value = crate::problem::json_of(headers, body.as_bytes())?;
    let Some(object) = asked.as_object() else {
        return Err(Problem::bad_request(
            "the body has to be a JSON object of settings",
        ));
    };
    if object.is_empty() {
        return Err(Problem::bad_request(
            "the body names no settings, so there is nothing to change",
        ));
    }

    let mut members = Vec::with_capacity(object.len());
    for (setting, value) in object {
        // Before the value is read, so `null` and an object are refused as a list is.
        if let Some(problem) = held_table_refusal(file, setting) {
            return Err(problem);
        }
        // `null` takes the setting out of the file, so its default applies (RFC 7396 section 2).
        if value.is_null() {
            members.push(Payload::Unset {
                path: PathBuf::from(file),
                setting: setting.clone(),
            });
            continue;
        }
        // JSON in, TOML out. They spell a number and a string the same way and a
        // list the same way, which is what makes this honest for the settings
        // these files hold. A value neither can express is refused rather than
        // guessed at.
        // A list takes values alone. `null` there has no place in the file.
        if holds_null(value) {
            return Err(Problem::bad_request(format!(
                "{setting} holds null in its list, and a list takes values alone. To put the \
                 setting back to its default, send null for the whole of it"
            )));
        }
        // A list of objects is the whole of an array of tables, such as `forward`, and goes to
        // no other setting.
        if let Some(items) = value.as_array()
            && items.iter().any(serde_json::Value::is_object)
        {
            members.push(Payload::Set {
                path: PathBuf::from(file),
                setting: setting.clone(),
                value: tables_as_toml(file, setting, items)?,
            });
            continue;
        }
        let Some(toml) = json_as_toml(value) else {
            // With no object in it, what the value cannot carry is a number past what TOML holds,
            // and the hint about tables would send the caller the wrong way. Review found it.
            if !holds_object(value) {
                return Err(Problem::bad_request(format!(
                    "{setting} was sent as a number past what TOML holds. A whole number goes \
                     from -9223372036854775808 to 9223372036854775807"
                )));
            }
            // The file can hold a table. This body cannot carry one, because it changes one
            // setting at a time and a table is a group of them. Review found the earlier wording
            // blaming the file for that.
            return Err(Problem::bad_request(match own_lists(file) {
                Some(lists) => format!(
                    "{setting} was sent as a value this body cannot carry. {file} holds no \
                     table of settings, and its lists of tables, {lists}, go as lists of objects"
                ),
                None => format!(
                    "{setting} was sent as a value this body cannot carry. A list of tables, \
                     such as forward, goes as a list of objects. One key of a table such as \
                     [zones] goes by its dotted name, such as zones.default_ttl"
                ),
            }));
        };
        members.push(Payload::Set {
            path: PathBuf::from(file),
            setting: setting.clone(),
            value: toml,
        });
    }

    Ok(if members.len() == 1 {
        members.remove(0)
    } else {
        Payload::Batch(members)
    })
}

/// The refusal of `setting` of `file` where it names the table that holds a list of tables, such as
/// `transfer` of `zone.toml` (`config::rules::array_inside`), whatever its value. A body sends the
/// list by its own name: a list of objects, an empty list or `null`, which the table alone cannot
/// say. Without this, `null` would reach the applier as the unset of a table, which it refuses
/// with no word of the list. The setting is read as a TOML key path, as the applier reads it, so
/// `"transfer"` and `'transfer'` are refused too. A key that does not read is
/// the applier's to refuse.
fn held_table_refusal(file: &str, setting: &str) -> Option<Problem> {
    let array = config::rules::array_inside(std::path::Path::new(file), setting)?;
    let list = array.setting;
    Some(Problem::bad_request(format!(
        "{setting} is the table that holds {list}, and a body changes the list by its own name. \
         Send {list} as a list of objects, [] or null"
    )))
}

/// A JSON list of objects as the TOML list of inline tables that a `Set` of an array of tables
/// carries. A key sent as `null` is left out of its entry. Refused with 400 for a setting of `file`
/// that takes no tables, for a list that mixes objects with other values, and for an object that
/// holds an object.
fn tables_as_toml(
    file: &str,
    setting: &str,
    items: &[serde_json::Value],
) -> Result<String, Problem> {
    // By the key path, as the applier reads it, so a quoted spelling of the name takes its tables
    // as an empty list and `null` of it reach the writer.
    let takes_tables = config::rules::array_named(std::path::Path::new(file), setting).is_some();
    if !takes_tables {
        return Err(Problem::bad_request(match own_lists(file) {
            Some(lists) => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of {file}, {lists}, takes objects"
            ),
            None => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of the file, such as forward, takes objects"
            ),
        }));
    }
    let mut array = toml_edit::Array::new();
    for (at, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            return Err(Problem::bad_request(format!(
                "{setting} mixes objects with other values, and each entry of it is an object"
            )));
        };
        let mut entry = toml_edit::InlineTable::new();
        for (key, member) in object {
            // A key read as `null`, such as the `note` of a forward that has none, is a key the
            // entry leaves out, so the list that a read gave goes back as it came.
            if member.is_null() {
                continue;
            }
            // The place of the key, as the check of the file names it.
            let place = format!("{setting}[{at}].{key}");
            if holds_null(member) {
                return Err(Problem::bad_request(format!(
                    "{place} holds null in its list, and a list takes values alone. To leave the \
                     key out of the entry, send null for the whole of it"
                )));
            }
            let Some(value) = json_as_value(member) else {
                return Err(Problem::bad_request(format!(
                    "{place} was sent as a value this body cannot carry: an object, or a number \
                     past what TOML holds. Each key of an entry is a string, a number, a boolean \
                     or a list of those, or null to leave it out"
                )));
            };
            entry.insert(key, value);
        }
        array.push(entry);
    }
    Ok(array.to_string())
}

/// The lists of tables of `file` in words, such as `source, block, allow or regex`, where the
/// refusals of a body name the lists of the file itself: `blocking.toml` and `clients.toml`, which
/// hold no table of settings. `None` for every other file, whose refusals keep the words that name
/// `forward` and `[zones]`, byte for byte.
fn own_lists(file: &str) -> Option<String> {
    if file != config::blocking::FILE && file != config::clients::FILE {
        return None;
    }
    let names: Vec<&str> = config::rules::arrays_of(std::path::Path::new(file))
        .iter()
        .map(|array| array.setting)
        .collect();
    match names.split_last()? {
        (last, []) => Some((*last).to_string()),
        (last, rest) => Some(format!("{} or {last}", rest.join(", "))),
    }
}

/// Whether `value` is an object, or a list that holds one at any depth.
fn holds_object(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(_) => true,
        serde_json::Value::Array(items) => items.iter().any(holds_object),
        _ => false,
    }
}

/// Whether a list in `value`, at any depth, holds `null`.
fn holds_null(value: &serde_json::Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.is_null() || holds_null(item)))
}

/// One JSON value as the TOML text a configuration file holds.
///
/// Through `toml_edit` rather than through `format!`, because a string is not
/// written the same way in the two languages. Rust writes a control character as
/// `\u{7f}` and TOML spells it `\u007F`, so formatting the debug form produced
/// text that TOML then refused. Found by review.
fn json_as_toml(value: &serde_json::Value) -> Option<String> {
    Some(json_as_value(value)?.to_string())
}

fn json_as_value(value: &serde_json::Value) -> Option<toml_edit::Value> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(yes) => Some((*yes).into()),
        serde_json::Value::Number(number) => {
            // TOML integers are signed and 64 bits. A JSON number above that is
            // refused rather than turned into a float, which would change it.
            if let Some(whole) = number.as_i64() {
                Some(whole.into())
            } else if number.is_u64() || number.is_i64() {
                None
            } else {
                number.as_f64().map(Into::into)
            }
        }
        serde_json::Value::String(text) => Some(text.as_str().into()),
        serde_json::Value::Array(items) => {
            let mut array = toml_edit::Array::new();
            for item in items {
                array.push(json_as_value(item)?);
            }
            Some(array.into())
        }
        // A nested object is a table, and a table is a group of settings rather
        // than a value. Whoever wants to change one names it with a dotted
        // setting, which is what `Set` takes.
        serde_json::Value::Object(_) => None,
    }
}

/// Submit one payload as a command, and answer the way HTTP spells the outcome. The write keeps
/// `keep`, the charge of the body that the payload copies, until it ends.
pub(crate) async fn apply(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    apply_and_say(state, headers, payload, caller, Vec::new(), keep).await
}

/// How a route answers a refusal of the applier in its own words, where the shared answer is not
/// the one it means: `None` keeps the shared answer.
pub(crate) type Refinement = fn(&CommandError) -> Option<Problem>;

/// The shared answer of every refusal.
fn no_refinement(_: &CommandError) -> Option<Problem> {
    None
}

/// The identifier that [`apply_as`] gives the command of `identity`, where the request carries an
/// `Idempotency-Key`, and `None` where it carries none.
///
/// The caller is part of the key, so two people using one key by chance are two commands rather
/// than one answered for the other. By identifier and not by name: a rename would otherwise turn a
/// retry into a second command, and a name that comes back would collide with the account that
/// used to hold it. Found by review, twice.
pub(crate) fn keyed_id(
    headers: &HeaderMap,
    identity: &Payload,
    caller: &auth::Caller,
) -> Result<Option<config::CommandId>, Problem> {
    match headers.get("idempotency-key").map(|value| value.to_str()) {
        None => Ok(None),
        Some(Ok(key)) if key.trim().is_empty() => {
            Err(Problem::bad_request("the idempotency key is empty"))
        }
        Some(Ok(key)) => Ok(Some(config::command_id_for_key(
            "api",
            &format!("{}:{key}", caller.id),
            identity,
        ))),
        Some(Err(_)) => Err(Problem::bad_request("the idempotency key is not text")),
    }
}

/// The first answer of command `id`, where the ledger holds it, as a repeat through [`apply`]
/// gets it. `None` where the ledger holds no command of that id. For a route that checks the
/// state of the server before it submits: a repeat of a command that landed gets its first
/// answer, whatever the state is now. Review found a retry of a creation refused because the
/// defaults moved after it.
pub(crate) async fn repeat_answer(
    state: &ApiState,
    id: config::CommandId,
) -> Option<axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || config.repeat_of(&id)).await;
    match read {
        Ok(Ok(found)) => settled(found).map(|error| refused(state, &error, no_refinement)),
        Ok(Err(error)) => Some(Problem::from(&error).into_response()),
        Err(error) => Some(
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The change could not be read",
                crate::problem::ended(&error).to_string(),
            )
            .into_response(),
        ),
    }
}

/// The answer of a repeat that the ledger gives before the applier, or `None` where the route goes
/// on. A command that has not settled is decided under the lock of the applier, where a request
/// that races it gets its final answer. Review found the racer answered 409.
fn settled(found: Option<CommandError>) -> Option<CommandError> {
    found.filter(|error| !matches!(error, CommandError::Unfinished { .. }))
}

/// Answer `problem`, a refusal of a route by what it checked against revision `base`, under the
/// lock of the applier ([`config::ConfigManager::refuse_on`]). A malformed `If-Match` is its own
/// refusal first, and a stale one is the conflict that it always is. Without a key nothing is
/// recorded. With a key the refusal is recorded under the command of `identity`, so a retry of the
/// key gets the same refusal rather than applying: a deletion of a zone that is not there stays
/// refused after the zone is made. A repeat of a command that the ledger holds gets its first
/// answer instead, and where `base` no longer runs, the route checks again.
///
/// The record of a refusal waits for the lock of the applier, so it takes a place among the changes
/// that wait, and it waits until `deadline` at most, as a change does. Without both, a refusal that
/// a client gave up on kept its text in a blocking task that nothing counted. Found by review.
pub(crate) async fn refuse_keyed(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &Payload,
    caller: &auth::Caller,
    problem: Problem,
    base: u64,
    deadline: tokio::time::Instant,
) -> Step {
    // The callers of this pass an identity of the path or of a digest, which holds nothing of the
    // body. A route whose identity copies its body calls `refuse_keyed_as` with its charge.
    let refusal = Refused {
        identity,
        summary: None,
        caller,
        problem,
        base,
        deadline,
        keep: None,
    };
    refuse_keyed_as(state, headers, refusal).await
}

/// A refusal of a route, to answer and, with a key, to record (`refuse_keyed`).
pub(crate) struct Refused<'a> {
    /// The change that was refused, whose command a key names.
    pub(crate) identity: &'a Payload,
    /// The words of the audit row, for a change whose identity says nothing by itself.
    pub(crate) summary: Option<String>,
    pub(crate) caller: &'a auth::Caller,
    /// The answer.
    pub(crate) problem: Problem,
    /// The revision that the route checked against.
    pub(crate) base: u64,
    /// When the record has to have settled.
    pub(crate) deadline: tokio::time::Instant,
    /// What the blocking task of the record holds until it ends, as [`Change::keep`]: the charge of
    /// the body where the identity is made of it.
    pub(crate) keep: Option<Arc<Charge>>,
}

/// [`refuse_keyed`], with `summary` as the words of the audit row of a recorded refusal, for a
/// change whose identity is no payload that says what it was, such as a freeze.
pub(crate) async fn refuse_keyed_as(
    state: &ApiState,
    headers: &HeaderMap,
    refusal: Refused<'_>,
) -> Step {
    let Refused {
        identity,
        summary,
        caller,
        problem,
        base,
        deadline,
        keep,
    } = refusal;
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    let keyed = match keyed_id(headers, identity, caller) {
        Ok(id) => id.map(|id| Command {
            id,
            origin: config::ChangeOrigin::Api {
                user: caller.name.clone(),
            },
            revision: against.clone(),
            payload: identity.clone(),
        }),
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    if tokio::time::Instant::now() >= deadline {
        return Step::Answer(out_of_time().into_response());
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Step::Answer(too_many_changes().into_response());
    };
    let config = std::sync::Arc::clone(&state.config);
    let detail = problem.detail.clone();
    let now = now_seconds();
    let named = keyed.as_ref().map(|command| command.id.to_string());
    let recording = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        config.refuse_on(
            keyed.as_ref(),
            summary.as_deref(),
            against.as_ref(),
            &detail,
            base,
            now,
        )
    });
    // A refusal is answered once the applier decided it, never before: a stale `If-Match` is a
    // conflict, not the refusal. Without a key nothing is recorded, so a refusal that the applier
    // has not decided by the deadline is safe to send again. Review found it answered undecided.
    let Ok(recorded) = tokio::time::timeout_at(deadline, recording).await else {
        return Step::Answer(match named {
            Some(name) => still_writing(&name).into_response(),
            None => out_of_time().into_response(),
        });
    };
    match recorded {
        Ok(Ok(())) => Step::Answer(problem.into_response()),
        Ok(Err(CommandError::Moved { .. })) => Step::Again,
        Ok(Err(error)) => Step::Answer(refused(state, &error, no_refinement)),
        Err(error) => Step::Answer(
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The refusal could not be recorded",
                crate::problem::ended(&error).to_string(),
            )
            .into_response(),
        ),
    }
}

/// The answer of a refusal of the applier. A repeat of a command that was applied is the answer
/// that the first attempt got, with what waits for a restart now.
fn refused(state: &ApiState, error: &CommandError, refine: Refinement) -> axum::response::Response {
    match error {
        CommandError::AlreadyApplied(applied) => (
            StatusCode::OK,
            Json(Applied {
                revision: Revision::new(applied.revision),
                command: applied.id.to_string(),
                // A retry is answered with what the first attempt got, and what the
                // log still carries is a fact about now rather than about then.
                still_stored: Vec::new(),
                // A fact about now too, as the field says of every answer.
                waits_for_restart: waits_for_restart(state, &state.live.snapshot().node),
            }),
        )
            .into_response(),
        error => refine(error)
            .unwrap_or_else(|| Problem::from(error))
            .into_response(),
    }
}

/// The same, with something extra to say in the answer.
async fn apply_and_say(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
    turned_off: Vec<query_log::Column>,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    let change = Change {
        payload,
        identity: None,
        caller,
        turned_off,
        refine: no_refinement,
        base: None,
        deadline: None,
        keep,
    };
    match change_on(state, headers, change).await {
        Step::Answer(answer) => answer,
        // Without a base nothing moves under the change.
        Step::Again => moving().into_response(),
    }
}

/// One change for [`change_on`].
pub(crate) struct Change<'a> {
    pub(crate) payload: Payload,
    /// What names the command, where it is not `payload`.
    pub(crate) identity: Option<&'a Payload>,
    pub(crate) caller: &'a auth::Caller,
    pub(crate) turned_off: Vec<query_log::Column>,
    pub(crate) refine: Refinement,
    /// The revision that the route checked the change against, where the request names none in
    /// `If-Match`: the change is applied only where it still runs ([`config::ConfigManager::submit_on`]).
    pub(crate) base: Option<u64>,
    /// When the change has to have settled, for a route that tries more than once. Every try waits
    /// until this one instant, so three tries wait `WRITE_TIMEOUT` together and not each, and the
    /// change still answers inside `REQUEST_TIMEOUT`. `None` is `WRITE_TIMEOUT` from now. Found
    /// by review.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// What the blocking task of the change holds until it ends: the charge of the body whose text
    /// the payload carries, its bytes and, for a large body, its place ([`crate::guard::Charge`]).
    /// `None` only where nothing of the body reaches the payload, such as a payload of the path.
    /// Review found every settings write passing `None`, so a write held past its answer kept a
    /// copy of its body that the budget called free.
    pub(crate) keep: Option<Arc<Charge>>,
}

/// What a route does next with a change.
pub(crate) enum Step {
    /// The answer of the request.
    Answer(axum::response::Response),
    /// The revision that the route checked against moved, and nothing was recorded: the route reads
    /// the configuration again and checks again.
    Again,
}

/// The answer of a change that found every place among the changes that wait taken.
pub(crate) fn too_many_changes() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too-many-changes",
        "Too many changes are waiting",
        format!(
            "{} changes are already waiting for the write path. Try again in a moment",
            crate::WRITING_AT_ONCE
        ),
    )
}

/// The answer of command `name`, which has not settled by its deadline.
///
/// The answer carries the command's identifier, which is what makes the uncertainty resolvable. A
/// client that sent a key retries with it and gets the first attempt's outcome. A client that sent
/// none cannot: a retry derives a new identifier once the revision moves. So it is given the
/// identifier to look for in the history instead. Found by review, twice: the layer's bare 503 said
/// nothing, and the first fix told a keyless client to do something it had no way to do.
pub(crate) fn still_writing(name: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        format!(
            "the write path has held this for {} seconds, so this change is neither applied nor \
             refused yet. It is command {name}. Send it again with the same Idempotency-Key to get \
             its outcome, or read /api/revisions and look for that identifier, or for it with \
             `#` and a revision after it, the name of a later attempt of a change sent with no key",
            WRITE_TIMEOUT.as_secs(),
        ),
    )
}

/// The answer of a request whose deadline passed before anything of it was recorded: a try that
/// would start with no time left, a read of the ledger that did not finish, or a refusal with no
/// key that the applier had not decided. It is safe to send again.
pub(crate) fn out_of_time() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "out-of-time",
        "The request ran out of time",
        format!(
            "the write path held this request for {} seconds, and nothing of this request is \
             recorded. Send it again in a moment, with the same Idempotency-Key where it had one",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// The answer of a read of the ledger, for a key, that did not finish by the deadline. An earlier
/// try of the key may have landed, so the answer claims nothing about it and asks for the same key
/// again. Found by review: the answer of no record told such a client that nothing landed.
pub(crate) fn ledger_unread() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "ledger-unread",
        "The outcome of this key could not be read in time",
        format!(
            "the ledger did not answer for this Idempotency-Key within {} seconds, so an earlier \
             try of it may have landed. Send it again with the same Idempotency-Key to get its \
             outcome",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// The answer of a route whose checks met another revision each time it tried.
pub(crate) fn moving() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "configuration-moving",
        "The configuration kept changing",
        "other changes landed each time this change was checked, so it was not applied. Send it \
         again in a moment",
    )
}

/// What the task of a change did: the outcome of the save, or the grants that a caller below admin
/// cannot give, where nothing was saved.
enum Written {
    Done(Result<config::Applied, CommandError>),
    Needs(config::grants::Grants),
}

/// The 403 of a change that gives what an admin alone gives: it names each
/// source and why, and no address.
pub(crate) fn needs_admin(caller: &auth::Caller, grants: &config::grants::Grants) -> Problem {
    use crate::problem::{Grant, GrantedSource};
    let named = |ids: &[blocklist::SourceId]| {
        ids.iter()
            .map(|id| format!("`{}`", id.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut why = Vec::new();
    if !grants.private().is_empty() {
        why.push(format!(
            "private = true on {} lets this server reach the network inside the house",
            named(grants.private())
        ));
    }
    if !grants.proxied().is_empty() {
        why.push(format!(
            "{} names a url outside the catalog of known lists through the outbound proxy, where \
             this server cannot check where the proxy connects",
            named(grants.proxied())
        ));
    }
    if !grants.proxy().is_empty() {
        why.push(format!(
            "another outbound proxy under {} is where the fetch connects first, and an address of \
             the house there would be knocked on",
            named(grants.proxy())
        ));
    }
    // The ids by grant, in the order of the reasons, so a client reads them without the words.
    let sources = [
        (Grant::Private, grants.private()),
        (Grant::Proxied, grants.proxied()),
        (Grant::Proxy, grants.proxy()),
    ]
    .into_iter()
    .flat_map(|(grant, ids)| {
        ids.iter().map(move |id| GrantedSource {
            id: String::from(id.as_str()),
            grant,
        })
    })
    .collect();
    Problem {
        sources: Some(sources),
        ..Problem::new(
            StatusCode::FORBIDDEN,
            "needs-admin",
            "This change needs an admin",
            format!(
                "{} is {}, and an admin alone makes this change: {}. An admin makes it, or take \
                 that out of the change",
                caller.name,
                caller.role.with_article(),
                why.join("; and ")
            ),
        )
    }
}

/// Submit `change` as a command, and say what the route does next.
pub(crate) async fn change_on(state: &ApiState, headers: &HeaderMap, change: Change<'_>) -> Step {
    let Change {
        payload,
        identity,
        caller,
        turned_off,
        refine,
        base,
        deadline,
        keep,
    } = change;
    let until = deadline.unwrap_or_else(|| tokio::time::Instant::now() + WRITE_TIMEOUT);
    // A try that starts with no time left would only report that it has not settled, so it is
    // not started, and nothing is recorded.
    if tokio::time::Instant::now() >= until {
        return Step::Answer(out_of_time().into_response());
    }
    let identity = identity.unwrap_or(&payload);
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(problem) => return Step::Answer(problem.into_response()),
    };

    // The client's key, or one derived from what is being applied. A client that
    // retries after a timeout gets the first attempt's answer, and the header is
    // how it asks for that.
    //
    // A key is hashed **with** the change rather than used as the identifier, so
    // one key cannot answer for two different changes. Without a key, the
    // identifier carries the revision that is running: A, then B, then A again is
    // three changes, and a bare retry of A is one. Deriving it from revision zero
    // instead made the third one look like a repeat of the first, and it silently
    // did not happen. Both found by review.
    // A caller that chose a key promises itself exact replay, and that promise needs
    // every attempt in the ledger. A caller that chose none gets the other rule: writing
    // what is already there is not a change and spends no revision number.
    // Found by review.
    let keyed = headers.contains_key("idempotency-key");
    let id = match keyed_id(headers, identity, caller) {
        Ok(Some(id)) => id,
        Ok(None) => match &against {
            Some(against) => config::command_id_against("api", identity, against),
            None => config::command_id("api", identity, base.unwrap_or(state.live.revision())),
        },
        Err(problem) => return Step::Answer(problem.into_response()),
    };

    let command = Command {
        id: id.clone(),
        // Who asked, by name. The audit trail says which identity made a change,
        // which is the whole point of having identities: a row saying "api" tells
        // an operator nothing they did not know. Found by review.
        origin: config::ChangeOrigin::Api {
            user: caller.name.clone(),
        },
        revision: against,
        payload,
    };

    // A place in the queue, taken before the task is started. A client that gives up
    // leaves its task waiting for the write lock, and without this a caller can fill
    // the blocking pool with work nobody is waiting for. Found by review.
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Step::Answer(too_many_changes().into_response());
    };

    let config = std::sync::Arc::clone(&state.config);
    let now = now_seconds();
    let id_for_answer = command.id.to_string();
    // A base of the route counts beside the revision that the request names in `If-Match`: the
    // applier checks both under its lock. The base moved is a check again, and a stale `If-Match`
    // is the conflict that it always was. Review found `If-Match` dropping the base, so a request
    // that named the newest revision acted on a view of an older one.
    // A caller below admin gives nothing that an admin alone gives: the manager judges the grants of
    // the change under its lock, and the save is pinned to the revision it judged.
    let limited = Sees::of(caller) == Sees::Coarse;
    let writing = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        // Without a key, a repeat of a refused change is judged again as a new attempt, and a
        // repeat of one that landed or has not settled gets its first answer.
        let save = |command: Command, base: Option<u64>| match (keyed, base) {
            (true, Some(base)) => config.submit_on(command, base, false, now),
            (true, None) => config.submit(command, now),
            (false, base) => config.submit_without_key(command, base, now),
        };
        if !limited {
            return Written::Done(save(command, base));
        }
        // Where the route names no base, a revision that lands between the judge and the save is
        // judged again, twice at most.
        for _ in 0..3 {
            let granting = match config.grants_of(&command, keyed, now) {
                Ok(granting) => granting,
                Err(error) => return Written::Done(Err(error)),
            };
            if !granting.grants.is_empty() {
                return Written::Needs(granting.grants);
            }
            // Nothing that can give a grant, or no revision to pin to: the save of before.
            if granting.revision.is_none() {
                return Written::Done(save(command, base));
            }
            let pinned = match (base, granting.revision) {
                (Some(base), Some(judged)) if base != judged => {
                    return Written::Done(Err(CommandError::Moved { base }));
                }
                (Some(base), _) => Some(base),
                (None, judged) => judged,
            };
            match save(command.clone(), pinned) {
                Err(CommandError::Moved { .. }) if base.is_none() => continue,
                done => return Written::Done(done),
            }
        }
        Written::Done(Err(CommandError::Moved {
            base: base.unwrap_or_default(),
        }))
    });

    // A change takes milliseconds and waits for one lock. Past this, something is
    // holding the write path, and the honest answer says the outcome is unknown:
    // giving up on the wait does not cancel the work, so it can still land.
    //
    // The answer carries the command's identifier, which is what makes the
    // uncertainty resolvable. A client that sent a key retries with it and gets
    // the first attempt's outcome. A client that sent none cannot: a retry
    // derives a new identifier once the revision moves. So it is given the
    // identifier to look for in the history instead. Found by review, twice: the
    // layer's bare 503 said nothing, and the first fix told a keyless client to
    // do something it had no way to do.
    let submitted = match tokio::time::timeout_at(until, writing).await {
        Ok(submitted) => submitted,
        Err(_) => return Step::Answer(still_writing(&id_for_answer).into_response()),
    };

    let submitted = match submitted {
        Ok(Written::Needs(grants)) => {
            return Step::Answer(needs_admin(caller, &grants).into_response());
        }
        Ok(Written::Done(done)) => Ok(done),
        Err(error) => Err(error),
    };
    Step::Answer(match submitted {
        Ok(Err(CommandError::Moved { .. })) => return Step::Again,
        Ok(Ok(applied)) => (
            StatusCode::OK,
            Json(Applied {
                revision: Revision::new(applied.revision),
                command: applied.id.to_string(),
                // After the change, so a row written between the request and the
                // change is counted.
                still_stored: still_carried(state, turned_off).await,
                // The running revision is the one of the change, published before the submit
                // returned, unless a later change landed in between. Then the list is of that one.
                waits_for_restart: waits_for_restart(state, &state.live.snapshot().node),
            }),
        )
            .into_response(),
        // Already applied is the answer the first attempt got, which is what a
        // retry is asking for.
        Ok(Err(error)) => refused(state, &error, refine),
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
    })
}

pub(crate) fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The OpenAPI document, derived from the handlers' own types.
///
/// Derived rather than written, so the document cannot drift from the code. A
/// route missing from it is a route nobody outside can discover, and the test
/// below is what catches one.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        health::health,
        crate::catalog::read_catalog,
        crate::forwarder_catalog::read_forwarder_catalog,
        blocking_sources::blocking_sources,
        blocking_sources::refresh_blocklist_source,
        crate::blocking_refresh::refresh_all,
        blocking_sources::accept_blocklist_source,
        crate::list_upload::route::upload,
        crate::list_upload::read::read_list_file,
        crate::list_upload::delete::delete_list_file,
        crate::list_import::import_entries,
        crate::list_import::export::export_entries,
        blocking_state::blocking_state,
        blocking_state::set_blocking_state,
        openapi,
        read_server,
        patch_server,
        replace_server,
        read_node,
        patch_node,
        replace_node,
        read_blocking,
        patch_blocking,
        replace_blocking,
        patch_clients,
        replace_clients,
        crate::dry_run::check_server,
        crate::dry_run::check_node,
        crate::dry_run::check_blocking,
        crate::dry_run::check_clients,
        read_accounts,
        create_account,
        patch_account,
        delete_account,
        account_history,
        revisions,
        rollback,
        crate::difference::difference,
        setup_state,
        setup,
        log_in,
        read_session,
        log_out,
        list_tokens,
        create_token,
        revoke_token,
        set_password,
        clients,
        queries,
        redact,
        stats::hourly,
        stats::top,
        stats::top_blocked,
        stats::latency,
        crate::logs::route::logs,
        crate::info::read,
        crate::search::search,
        crate::cache::browse,
        crate::cache::flush,
        crate::dns_client::route::ask_server,
        crate::zone_clock_resume::resume,
        crate::node_secrets::read_node_secrets,
        crate::node_secrets::write_node_secret,
        crate::node_secrets::clear_node_secret,
    ),
    components(schemas(
        crate::node_secrets::NodeSecrets,
        crate::node_secrets::NodeSecretEntry,
        crate::node_secrets::SecretValue,
        crate::node_secrets::SecretChanged,
        crate::node_secrets::SecretReload,
        crate::node_secrets::SecretReloadReason,
        config::raw::Server,
        ServerPatch,
        config::raw::ZoneDefaults,
        config::raw::Node,
        crate::setting_rules::NodePatch,
        config::raw::Blocking,
        crate::setting_rules::BlockingPatch,
        Health,
        Liveness,
        Failure,
        BlockingHealth,
        EmptySource,
        SourceReport,
        crate::blocking_refresh::RefreshAll,
        crate::blocking_refresh::SourceRun,
        crate::blocking_refresh::SourceRunOutcome,
        SourceCounts,
        Serving,
        LastAttempt,
        Accepting,
        BlockingState,
        SetBlockingState,
        ClientPolicy,
        ClientRow,
        ClientGroup,
        config::raw::Clients,
        crate::setting_rules::ClientsPatch,
        RevisionRow,
        crate::difference::Difference,
        crate::difference::FileDifference,
        crate::difference::SettingDifference,
        Applied,
        crate::dry_run::CheckedChange,
        Problem,
        setup_token::SetupState,
        Setup,
        Identity,
        Login,
        TokenRow,
        NewToken,
        Created,
        NewPassword,
        TopKind,
        QuerySource,
        QueryPolicy,
        QuerySort,
        QueryOrder,
        QueryTransport,
        QueryPath,
        QueryStep,
        QueryStepProtocol,
        QueryStepPurpose,
        crate::info::Info,
        crate::catalog::CatalogEntry,
        crate::list_upload::route::ListUploaded,
        crate::list_upload::route::UploadAction,
        crate::list_import::ListImported,
        crate::list_import::ImportInto,
        crate::list_import::export::ExportList,
        crate::list_upload::problem::ListUnusable,
        crate::list_upload::problem::ListShrinks,
        crate::list_upload::problem::UnusableGate,
        crate::list_upload::problem::ListCounts,
        crate::catalog::CatalogTopic,
        crate::catalog::CatalogFormat,
        crate::forwarder_catalog::ForwarderCatalogEntry,
        crate::forwarder_catalog::ForwarderTransportEntries,
        crate::forwarder_catalog::ForwarderTransport,
        crate::forwarder_catalog::ForwarderFilter,
        crate::forwarder_catalog::ForwarderStated,
        crate::search::Search,
        crate::search::SearchRule,
        crate::search::SearchMatch,
        crate::search::SearchBypass,
        crate::search::SearchDecision,
        crate::dns_client::DnsClientQuery,
        crate::dns_client::DnsClientReply,
        crate::dns_client::DnsClientServer,
        crate::dns_client::DnsClientOutcome,
        crate::dns_client::DnsClientAttempt,
        crate::dns_client::DnsClientAttemptOutcome,
        crate::dns_client::DnsClientTransport,
        crate::dns_client::DnsClientMessage,
        crate::dns_client::DnsClientFlags,
        crate::dns_client::DnsClientQuestion,
        crate::dns_client::DnsClientRecord,
        crate::dns_client::DnsClientEdns,
        crate::dns_client::DnsClientExtendedError,
        crate::dns_client::DnsClientOption,
        crate::dns_client::DnsClientCounts,
        crate::dns_client::NotAddableReason,
        crate::cache::CacheView,
        crate::cache::CacheEntry,
        crate::cache::EntryKind,
        crate::cache::ValidationState,
        crate::cache::NameDenied,
        crate::cache::TailoredEntry,
        crate::cache::CutEntry,
        crate::cache::CutServer,
        crate::cache::BelowEntry,
        crate::cache::CacheTotals,
        crate::cache::AnswerTotals,
        crate::cache::TailoredTotals,
        crate::cache::CutTotals,
        crate::cache::SpanTotals,
        crate::cache::FlushCache,
        crate::cache::CacheFlushed,
        crate::cache::FlushCounts,
        crate::expiry::ZoneExpiryRow,
        crate::expiry::BlockedReason,
        crate::expiry::PassedState,
        crate::expiry::ExpiryHealth,
        crate::expiry::GateWord,
        crate::expiry::ZoneClockHealth,
        crate::expiry::ZoneClockState,
        crate::expiry::HoldEndWord,
        crate::expiry::UnwrittenStep,
        crate::expiry::ExpiryZoneHealth,
        crate::zone_clock_resume::ZoneClockResumed,
        ZoneState,
        ZoneHealthState,
        QueryLogHealth,
        crate::telemetry_health::TelemetryStorage,
        crate::telemetry_health::OffReason,
        crate::telemetry_health::FullReason,
        crate::telemetry_health::EmptiedReason,
        crate::telemetry_health::OldCopyState,
        crate::listener_device_health::ListenSetting,
        crate::listener_device_health::ListenerDeviceState,
        DiscoveryUpgradeKind,
        CertificateHealthState,
        ClockHealthState,
        NegativeTrustAnchorState,
        AttemptState,
        SourceReportState,
        SourceAction,
        BlockingSwitch,
        RevisionOrigin,
        RevisionState,
        AccountRole,
        GroupSources,
        BlockedMode,
        PrivateRelay,
        QueryBlockOrigin,
        QueryKind,
        QueryColumn,
    )),
    info(
        title = "Tadoru",
        version = CONTRACT_VERSION,
        description = "The management API. Every change is a command and every read is what the server is running.",
    ),
    modifiers(
        &AddZones,
        &HowToAuthenticate,
        &TheGuardAnswers,
        &HealthIsEither,
        &RefusalsAreEither,
        &ListFileIsBinary,
        &SettingRules
    ),
    security(("bearer" = []), ("session" = [])),
)]
pub struct ApiDoc;

/// What the document says about credentials, which the derive cannot say by itself.
///
/// Two ways in, and they are not interchangeable: a program sends a bearer token, and a
/// browser sends the session cookie plus the forgery header on every change.
/// A document that names neither describes an API that looks
/// unauthenticated, so a client generator produces calls that cannot work and a reader
/// cannot tell which routes need what. Found by review.
pub struct HowToAuthenticate;

impl utoipa::Modify for HowToAuthenticate {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme,
        };

        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "An API token, as `<id>.<secret>`. Shown once, when it is made.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                crate::auth::COOKIE,
                "A session from `POST /api/session`. Every change also needs the \
                 `x-csrf-token` header, because a browser sends a cookie whether or not \
                 the page meant to.",
            ))),
        );
    }
}

/// The 200 of `/api/health` is the whole `Health` report or `Liveness` alone, which the derive
/// cannot say. `anyOf`, not `oneOf`: a whole report holds `live` too, so it matches both, and
/// `oneOf` would refuse every whole report.
pub struct HealthIsEither;

impl utoipa::Modify for HealthIsEither {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{AnyOfBuilder, Schema};
        use utoipa::openapi::{Ref, RefOr};
        let Some(RefOr::T(answer)) = openapi
            .paths
            .paths
            .get_mut("/api/health")
            .and_then(|item| item.get.as_mut())
            .and_then(|operation| operation.responses.responses.get_mut("200"))
        else {
            return;
        };
        if let Some(RefOr::T(content)) = answer.content.get_mut("application/json") {
            content.schema = Some(RefOr::T(Schema::AnyOf(
                AnyOfBuilder::new()
                    .item(Ref::from_schema_name("Health"))
                    .item(Ref::from_schema_name("Liveness"))
                    .build(),
            )));
        }
    }
}

/// The number a client checks to know what shape it is talking to.
///
/// The path carries no version, so this field is the whole discriminator. It goes up on a change
/// that breaks a client, and never for a release that does not. The crate version cannot do this
/// job: it moves for every release and it does not move during development, so a client watching it
/// learns both too much and nothing.
///
/// - 2: the entity tag of a read names the revision and its record, `If-Match` takes a list of
///   such tags and a bare revision matches nothing, only the reads of the configuration carry a
///   tag, and a row of `/api/revisions` carries the tag of its revision.
/// - 3: `GET /api/stats/top` answers an object, with the list in `ranks`, where it answered the
///   list alone, and both top lists carry `names_since`.
pub const CONTRACT_VERSION: &str = "3";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/place_settings_tests.rs"]
mod place_settings_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/read_blocking_tests.rs"]
mod read_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/patch_blocking_tests.rs"]
mod patch_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/put_blocking_tests.rs"]
mod put_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/check_blocking_tests.rs"]
mod check_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/grant_tests.rs"]
mod grant_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/read_clients_tests.rs"]
mod read_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/patch_clients_tests.rs"]
mod patch_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/put_clients_tests.rs"]
mod put_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/write_charge_tests.rs"]
mod write_charge_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/check_clients_tests.rs"]
mod check_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/account_failures_tests.rs"]
mod account_failures_tests;

#[cfg(test)]
#[path = "routes/target_tests.rs"]
mod target_tests;

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use client_keys::log_in_through;
    use tower::ServiceExt as _;

    pub(super) fn served() -> (
        tempfile::TempDir,
        Router,
        std::sync::Arc<config::ConfigManager>,
    ) {
        let (dir, state, manager, _) = crate::testing::served();
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
        )
    }

    /// Wait until the query log holds this many rows.
    ///
    /// The writer batches, so a test that records rows and reads them at once reads
    /// none. This is the same wait a dashboard would see.
    pub(super) async fn wait_for_rows(router: &Router, want: usize) {
        for _ in 0..40 {
            let (_, body) = call(router, get("/api/queries")).await;
            let answered: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if answered["rows"]
                .as_array()
                .is_some_and(|rows| rows.len() >= want)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the query log never held {want} rows");
    }

    /// A request that carries the test server's token.
    ///
    /// Every route but `/health`, `/openapi.json` and `/setup` needs credentials,
    /// so the default here is to have them. The tests that
    /// are about not having them build their own request.
    pub(super) fn signed() -> axum::http::request::Builder {
        Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
    }

    /// The status and the body of one request.
    pub(super) async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(super) fn patch(body: &str) -> Request<Body> {
        signed()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    pub(super) fn get(path: &str) -> Request<Body> {
        signed().uri(path).body(Body::empty()).unwrap()
    }

    /// Every route is in the schema. A route without an entry is a route nobody
    /// outside can discover, and this is the test that catches one being added
    /// without documentation.
    #[tokio::test]
    async fn every_route_is_in_the_schema() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/openapi.json")).await;
        assert_eq!(status, StatusCode::OK);

        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        let paths = document["paths"]
            .as_object()
            .expect("the document has paths");
        for route in PATHS {
            assert!(
                paths.contains_key(*route),
                "{route} is served and not in the schema"
            );
        }
        assert_eq!(
            paths.len(),
            PATHS.len(),
            "the schema and the router disagree about how many routes there are"
        );
    }

    /// The mount is `/api`, and the old versioned prefix is gone rather than answering both ways. A
    /// move that leaves the old paths working leaves two interfaces, which is the thing that this
    /// mount avoids.
    #[tokio::test]
    async fn the_mount_is_api_and_nothing_else() {
        let (_dir, router, _) = served();

        assert_eq!(call(&router, get("/api/health")).await.0, StatusCode::OK);
        for gone in [
            "/api/v1/health",
            "/api/health/",
            "/apiary/health",
            "/health",
        ] {
            assert_eq!(
                call(&router, get(gone)).await.0,
                StatusCode::NOT_FOUND,
                "{gone} still answers"
            );
        }

        // A known path with the wrong method is 405, not 404. A client that gets 404
        // there looks for a path that is right in front of it.
        let posted = signed()
            .method("POST")
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            call(&router, posted).await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    /// The schema carries the contract version, because the path no longer carries
    /// one. A client with no discriminator anywhere cannot tell what it is
    /// talking to.
    #[tokio::test]
    async fn the_schema_says_which_contract_it_is() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["info"]["version"], CONTRACT_VERSION);
        // The entity tag and `If-Match` changed, and so did the answer of `GET /api/stats/top`, and
        // each of the two breaks a client.
        assert_eq!(CONTRACT_VERSION, "3");
    }

    /// A repeat that the ledger holds unsettled goes on to the applier, which decides it under its
    /// lock, and a settled one is answered at once.
    #[test]
    fn an_unsettled_repeat_goes_on_to_the_applier() {
        let id = config::CommandId::new("api:race").unwrap();
        let unfinished = CommandError::Unfinished {
            id: id.clone(),
            state: tadoru_core::CommandState::Received,
        };
        assert!(super::settled(Some(unfinished)).is_none());
        assert!(super::settled(None).is_none());
        let applied = CommandError::AlreadyApplied(config::Applied { id, revision: 7 });
        assert!(super::settled(Some(applied)).is_some());
    }

    /// A session in a later `Cookie` header is a credential that arrives, so it wins over the
    /// kernel's word on the socket: a viewer's session there changes nothing, though the first
    /// `Cookie` header holds another cookie alone. Review found the first header read alone, and
    /// the socket peer acting as the local operator.
    #[tokio::test]
    async fn a_session_in_a_later_cookie_header_wins_over_the_socket() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let jar = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"].as_str().unwrap().to_owned();
        let mut request = Request::builder()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .header("cookie", "theme=dark")
            .header("cookie", &jar)
            .header("x-csrf-token", &csrf)
            .body(Body::from(r#"{"udp_workers": 4}"#))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    /// A session cookie with no value is a credential that arrived, so a peer of the socket that
    /// sends it is refused with 401 rather than taken for the local operator. Review found the name
    /// alone passed over.
    #[tokio::test]
    async fn a_bare_session_cookie_wins_over_the_socket() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .header("cookie", "tadoru_session")
            .body(Body::from(r#"{"udp_workers": 4}"#))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// One setting changed, and the rest of the file left alone. The comments are
    /// what a program writing the whole file back would lose.
    #[tokio::test]
    async fn a_patch_changes_one_setting_and_keeps_the_comments() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 6"), "{text}");
        assert!(text.contains("#: server.toml"), "the comments went: {text}");
    }

    /// A setting the server cannot use is a problem document naming the field, not
    /// a bare 400. A web interface has to know which field to put the message
    /// next to.
    #[tokio::test]
    async fn a_value_the_server_refuses_names_the_setting() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":900}"#)).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["setting"], "max_retries");
        assert!(
            problem["detail"].as_str().unwrap().contains("0 to 10"),
            "{body}"
        );
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "a refused change became a revision"
        );
    }

    /// A stale `If-Match` is a conflict carrying the current revision, and the
    /// file is unchanged.
    #[tokio::test]
    async fn a_stale_if_match_is_a_conflict() {
        let (_dir, router, manager) = served();
        let first = crate::entity_tag::tag_of_for_tests(&manager, 1);
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        let running = manager.generations().current().unwrap().unwrap();

        let (status, body) = call(&router, patch_against(&first, r#"{"max_retries":5}"#)).await;

        assert_eq!(status, StatusCode::CONFLICT);
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["current_revision"], running);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(running),
            "the conflicting change was applied"
        );
    }

    /// A `PATCH` of `/api/server` with `body`, written against the entity tag `tag`.
    fn patch_against(tag: &str, body: &str) -> Request<Body> {
        signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("if-match", tag)
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    /// A tag of the running revision with another record, as a tag from before a restore that
    /// brought the revision number back, is the conflict of a stale tag, for each digit of its
    /// record, and nothing is applied. The applier decides it under its lock.
    #[tokio::test]
    async fn a_tag_of_another_record_is_a_conflict() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let start = tag.find('.').unwrap() + 1;
        for position in start..start + 32 {
            let mut other = tag.clone().into_bytes();
            other[position] = if other[position] == b'0' { b'1' } else { b'0' };
            let other = String::from_utf8(other).unwrap();
            // A key of its own for each, so each is a command of its own and not the repeat of
            // the refusal before it.
            let mut request = patch_against(&other, r#"{"max_retries":5}"#);
            request.headers_mut().insert(
                "idempotency-key",
                format!("digit-{position}").parse().unwrap(),
            );
            let (status, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::CONFLICT, "{other}: {body}");
            assert!(body.contains("stale-revision"), "{body}");
            assert!(body.contains("written against If-Match"), "{body}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A change with no key against a tag of another record is refused, and the same change
    /// against the tag of a read then applies: the two are two commands, because the identifier of
    /// a change with no key names its tags and not the revision alone. The test over the socket
    /// found the second refused as the repeat of the first.
    #[tokio::test]
    async fn a_refused_tag_does_not_answer_the_change_against_a_new_read() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let mut other = tag.clone().into_bytes();
        let last = other.len() - 2;
        other[last] = if other[last] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        let (status, body) = call(&router, patch_against(&other, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("stale-revision"), "{body}");
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A bare revision, as an older server gave it, is the conflict of a stale tag even where it is
    /// the running revision, and nothing is applied.
    #[tokio::test]
    async fn a_bare_revision_is_a_conflict() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch_against("\"1\"", r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["current_revision"], 1);
        assert!(body.contains("names no record"), "{body}");
        // Without its quotes it is no entity tag at all, so it does not read.
        let (status, body) = call(&router, patch_against("1", r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A repeated idempotency key applies once, and the second answer is the
    /// first. That is what a client retrying after a timeout is asking for.
    #[tokio::test]
    async fn a_repeated_idempotency_key_applies_once() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "the-same-change")
                .body(Body::from(r#"{"latency_alpha":42}"#))
                .unwrap()
        };

        let (first_status, first) = call(&router, keyed()).await;
        let (second_status, second) = call(&router, keyed()).await;

        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(second_status, StatusCode::OK);
        assert_eq!(first, second, "the retry got a different answer");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "it applied twice"
        );
    }

    /// A rollback is a new revision with the old content.
    #[tokio::test]
    async fn a_rollback_restores_an_older_revision() {
        let (_dir, router, manager) = served();
        call(&router, patch(r#"{"max_retries":7}"#)).await;

        let request = signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 3, "a rollback moved a number backwards");
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(!text.contains("max_retries = 7"), "{text}");
    }

    /// The history says what was applied, what refused, and where each came from.
    #[tokio::test]
    async fn the_history_shows_what_happened() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK);
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();

        assert!(
            history
                .iter()
                .any(|row| row["origin"] == "api" && row["state"] == "activated"),
            "{body}"
        );
        assert!(
            history
                .iter()
                .any(|row| row["state"] == "failed" && row["problem"].is_string()),
            "the refusal is not in the history: {body}"
        );
    }

    /// A first adoption that the build refused, and the next one that it took, are both in the
    /// history: the refused one with its reason, and the one that runs as revision 2, with names of
    /// their own.
    #[tokio::test]
    async fn the_history_holds_a_refused_adoption_and_the_one_after_it() {
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        hold.refuse_adoption
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (_dir, state, manager, _, _writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, hold);
        assert_eq!(manager.generations().current().unwrap(), Some(2));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK);
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let rows: Vec<(u64, &str, &str)> = history
            .iter()
            .map(|row| {
                (
                    row["revision"].as_u64().unwrap(),
                    row["state"].as_str().unwrap(),
                    row["origin"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![(2, "activated", "filesystem"), (1, "failed", "filesystem")],
            "{body}"
        );
        assert!(
            history[1]["problem"]
                .as_str()
                .is_some_and(|problem| problem.contains("holds no console")),
            "{body}"
        );
        assert_ne!(history[0]["command"], history[1]["command"], "{body}");
    }

    /// The history lists the revisions however many changes of records came after them, because
    /// it takes the rows with a revision before its limit. Review found the route filtering after
    /// the limit, which a page of changes of records through the API would have emptied.
    #[tokio::test]
    async fn the_history_keeps_its_revisions_under_changes_of_records() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        for at in 0..250 {
            let id = tadoru_core::CommandId::new(format!("record-{at}")).unwrap();
            ledger
                .record_without_revision(
                    &id,
                    &api,
                    "add a record",
                    &["example-test"],
                    UnixSeconds::new(i64::MAX / 2 + at),
                )
                .unwrap();
        }
        drop(ledger);

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert!(
            history
                .iter()
                .any(|row| row["origin"] == "api" && row["state"] == "activated"),
            "{body}"
        );
        assert!(history.iter().all(|row| row["revision"].is_u64()), "{body}");
    }

    /// The revisions of one page of the history, newest first, with the status of the answer.
    async fn revisions_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
        let (status, body) = call(router, get(&format!("/api/revisions{query}"))).await;
        if status != StatusCode::OK {
            return (status, Vec::new());
        }
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let revisions = rows.iter().map(|row| row["revision"].as_u64().unwrap());
        (status, revisions.collect())
    }

    /// The pages cover the list once: 450 revisions, refused ones among them, come in pages of
    /// 200, 200 and 50 by `before`, each once and newest first, and then an empty page. A revision
    /// that lands between two reads moves no row of the next page.
    #[tokio::test]
    async fn the_pages_cover_the_history_once() {
        let (dir, router, _) = served();
        let (_, first) = revisions_of(&router, "?limit=1000").await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        let record = |name: String| {
            let id = tadoru_core::CommandId::new(name).unwrap();
            ledger
                .record(&id, &api, "a change", UnixSeconds::new(100))
                .unwrap();
            id
        };
        for at in first.len()..450 {
            let id = record(format!("change-{at}"));
            if at % 7 == 0 {
                let refused = tadoru_core::CommandState::Failed;
                ledger
                    .set_state(&id, refused, Some("refused"), UnixSeconds::new(101))
                    .unwrap();
            }
        }

        let (status, page) = revisions_of(&router, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page.len(), 200, "the default is 200 rows");
        let mut seen = Vec::new();
        let mut before = None;
        let mut lengths = Vec::new();
        // Bounded, so a cursor that does not move fails here rather than looping.
        for _ in 0..10 {
            let query = before.map_or("?limit=200".to_owned(), |before: u64| {
                format!("?limit=200&before={before}")
            });
            let (status, page) = revisions_of(&router, &query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            if page.is_empty() {
                break;
            }
            lengths.push(page.len());
            before = page.last().copied();
            seen.extend(page);
        }
        assert_eq!(lengths, [200, 200, 50]);
        assert_eq!(seen, (1..=450).rev().collect::<Vec<u64>>());

        let (_, top) = revisions_of(&router, "?limit=200").await;
        record("one-more".to_owned());
        let next = format!("?limit=200&before={}", top.last().unwrap());
        let (_, next) = revisions_of(&router, &next).await;
        assert_eq!(
            next,
            (51..=250).rev().collect::<Vec<u64>>(),
            "a new row moved the page"
        );
        let (_, newest) = revisions_of(&router, "?limit=1").await;
        assert_eq!(newest, [451], "control: the new row is on the first page");
    }

    /// A page that does not read is a problem document, not the plain text 400 of the extractor.
    /// Control: the bounds themselves read.
    #[tokio::test]
    async fn a_bad_page_of_the_history_is_a_problem() {
        let (_dir, router, _) = served();
        for query in [
            "?limit=0",
            "?limit=1001",
            "?limit=x",
            "?before=x",
            "?before=-1",
            "?limit=1&limit=2",
        ] {
            let response = router
                .clone()
                .oneshot(get(&format!("/api/revisions{query}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            assert_eq!(kind, "application/problem+json", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{query}");
        }
        for query in [
            "?limit=1",
            "?limit=1000",
            "?before=0",
            "?before=18446744073709551615",
        ] {
            let (status, _) = revisions_of(&router, query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
        }
    }

    /// The `seq` of each row of one page of the account history, newest first, with the status.
    async fn seqs_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
        let (status, body) = call(router, get(&format!("/api/accounts/history{query}"))).await;
        if status != StatusCode::OK {
            return (status, Vec::new());
        }
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        (
            status,
            rows.iter()
                .map(|row| row["seq"].as_u64().unwrap())
                .collect(),
        )
    }

    /// The pages of the account history cover each change once by `seq`, and a change written
    /// between two reads moves no row of the next page.
    #[tokio::test]
    async fn the_pages_cover_the_account_history_once() {
        let (_dir, state, _, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let account = auth.accounts().unwrap().remove(0);
        let actor = state::Actor::nobody("test");
        let token = |id: String| state::Token {
            id,
            verifier: String::from("hashed"),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: UnixSeconds::new(100),
            expires_at: None,
            spent_at: None,
        };
        let (_, first) = seqs_of(&router, "?limit=1000").await;
        for n in first.len()..250 {
            auth.put_token(&token(format!("t{n}")), Some(&actor), UnixSeconds::new(100))
                .unwrap();
        }

        let (status, page) = seqs_of(&router, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page.len(), 200, "the default is 200 rows");
        let mut seen = Vec::new();
        let mut before = None;
        let mut lengths = Vec::new();
        for _ in 0..10 {
            let query = before.map_or("?limit=100".to_owned(), |before: u64| {
                format!("?limit=100&before={before}")
            });
            let (status, page) = seqs_of(&router, &query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            if page.is_empty() {
                break;
            }
            lengths.push(page.len());
            before = page.last().copied();
            seen.extend(page);
        }
        assert_eq!(lengths, [100, 100, 50]);
        let newest = seen[0];
        assert_eq!(seen, (1..=newest).rev().collect::<Vec<u64>>());

        let (_, top) = seqs_of(&router, "?limit=100").await;
        auth.put_token(
            &token("late".to_owned()),
            Some(&actor),
            UnixSeconds::new(100),
        )
        .unwrap();
        let next = format!("?limit=100&before={}", top.last().unwrap());
        let (_, next) = seqs_of(&router, &next).await;
        assert_eq!(
            next,
            (newest - 199..=newest - 100).rev().collect::<Vec<u64>>()
        );
        let (_, latest) = seqs_of(&router, "?limit=1").await;
        assert_eq!(
            latest,
            [newest + 1],
            "control: the new row is on the first page"
        );
    }

    /// A page of the account history that does not read is a problem document. Control: the
    /// bounds themselves read.
    #[tokio::test]
    async fn a_bad_page_of_the_account_history_is_a_problem() {
        let (_dir, router, _) = served();
        for query in [
            "?limit=0",
            "?limit=1001",
            "?limit=x",
            "?before=x",
            "?before=-1",
            "?limit=1&limit=2",
        ] {
            let response = router
                .clone()
                .oneshot(get(&format!("/api/accounts/history{query}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            assert_eq!(kind, "application/problem+json", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{query}");
        }
        for query in ["?limit=1", "?limit=1000"] {
            let (status, _) = seqs_of(&router, query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
        }
        let (status, none) = seqs_of(&router, "?before=0").await;
        assert_eq!((status, none), (StatusCode::OK, Vec::new()));
        let (_, all) = seqs_of(&router, "").await;
        assert!(!all.is_empty());
        let past = format!("?before={}", all[0] + 1);
        for query in ["?before=18446744073709551615", past.as_str()] {
            let (status, page) = seqs_of(&router, query).await;
            assert_eq!((status, &page), (StatusCode::OK, &all), "{query}");
        }
    }

    /// One row runs: after two applied revisions and a refused change, the newest applied one is
    /// the one row with `running` true. A rollback with its tag in `If-Match` applies, and with
    /// the tag of the revision before it answers 409.
    #[tokio::test]
    async fn one_row_of_the_history_runs() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let running: Vec<&serde_json::Value> =
            rows.iter().filter(|row| row["running"] == true).collect();
        assert_eq!(running.len(), 1, "{body}");
        assert_eq!(running[0]["revision"], 3, "{body}");
        let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["running"], false, "{body}");
        assert!(rows.iter().all(|row| row["running"].is_boolean()), "{body}");
        let tag = |revision: u64| {
            let row = rows.iter().find(|row| row["revision"] == revision).unwrap();
            row["tag"].as_str().unwrap().to_owned()
        };
        let rollback = |tag: String| {
            signed()
                .method("POST")
                .uri("/api/revisions/1/rollback")
                .header("if-match", tag)
                .body(Body::empty())
                .unwrap()
        };
        let (status, body) = call(&router, rollback(tag(2))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = call(&router, rollback(tag(3))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `running` follows the live revision, not the newest activated row: a newer row that says
    /// `activated` while nothing published it, as a crash between the flip and the publish can
    /// leave, is not the one that runs.
    #[tokio::test]
    async fn running_is_the_live_revision_and_not_the_newest_activated_row() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let id = tadoru_core::CommandId::new("unpublished".to_owned()).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        ledger
            .record(&id, &api, "a change", UnixSeconds::new(100))
            .unwrap();
        let activated = tadoru_core::CommandState::Activated;
        ledger
            .set_state(&id, activated, None, UnixSeconds::new(101))
            .unwrap();
        drop(ledger);
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(rows[0]["revision"], 3, "{body}");
        assert_eq!(rows[0]["state"], "activated", "{body}");
        assert_eq!(rows[0]["running"], false, "{body}");
        let running: Vec<&serde_json::Value> =
            rows.iter().filter(|row| row["running"] == true).collect();
        assert_eq!(running.len(), 1, "{body}");
        assert_eq!(running[0]["revision"], 2, "{body}");
    }

    /// Where the running row is not on the page, no row of the page says `running`.
    #[tokio::test]
    async fn a_page_without_the_running_row_has_none_running() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let (status, body) = call(&router, get("/api/revisions?before=2")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(rows.len(), 1, "{body}");
        assert_eq!(rows[0]["running"], false, "{body}");
        let (_, body) = call(&router, get("/api/revisions?limit=1")).await;
        assert!(body.contains(r#""running":true"#), "control: {body}");
    }

    /// The rows of the newest page of the history, by revision.
    async fn history_by_revision(
        router: &Router,
    ) -> std::collections::BTreeMap<u64, serde_json::Value> {
        let (status, body) = call(router, get("/api/revisions?limit=1000")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        rows.into_iter()
            .map(|row| (row["revision"].as_u64().unwrap(), row))
            .collect()
    }

    /// The revisions of `rows` whose `restorable` is true, newest first.
    fn restorable_of(rows: &std::collections::BTreeMap<u64, serde_json::Value>) -> Vec<u64> {
        let restorable = rows.iter().filter(|(_, row)| row["restorable"] == true);
        restorable.map(|(revision, _)| *revision).rev().collect()
    }

    /// `restorable` follows the disk: after 12 applied revisions, the 10 below the running one read
    /// true, and the running one and the older ones, whose directories the prune deleted, read
    /// false. A directory deleted by hand reads false at the next read, and a rollback to it
    /// answers 422. Control: the row below it, whose directory stays, reads true.
    #[tokio::test]
    async fn restorable_follows_the_kept_generations() {
        let (dir, router, _) = served();
        for at in 0..12 {
            let (status, body) = call(
                &router,
                patch(&format!(r#"{{"max_retries":{}}}"#, 7 + at % 2)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let rows = history_by_revision(&router).await;
        let running = *rows
            .iter()
            .find(|(_, row)| row["running"] == true)
            .unwrap()
            .0;
        assert!(running >= 13, "12 revisions and the first: {running}");
        assert!(rows.values().all(|row| row["restorable"].is_boolean()));
        let below: Vec<u64> = (running - 10..running).rev().collect();
        assert_eq!(restorable_of(&rows), below);

        let gone = running - 4;
        let directory = dir.path().join("state/generations").join(gone.to_string());
        std::fs::remove_dir_all(directory).unwrap();
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&gone]["restorable"], false);
        assert_eq!(rows[&(gone - 1)]["restorable"], true, "control");
        let rollback = signed()
            .method("POST")
            .uri(format!("/api/revisions/{gone}/rollback"))
            .header("if-match", rows[&running]["tag"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, rollback).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains(&format!("generations/{gone}")), "{body}");
    }

    /// A kept directory replaced by a symbolic link to a copy of itself reads `restorable` false,
    /// and a rollback to it answers 422: the rollback opens the directory as the server opens a
    /// path, with `O_NOFOLLOW`, and does not read the copy that the link points at. The difference
    /// of it answers 404, as for a revision that is not kept, and the revision that ran still runs.
    /// Control: the row below it, a directory, reads true.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_generation_that_is_a_link_is_not_restorable() {
        let (dir, router, _) = served();
        for retries in [3, 4, 5] {
            let (status, body) =
                call(&router, patch(&format!(r#"{{"max_retries":{retries}}}"#))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let rows = history_by_revision(&router).await;
        let running = *rows
            .iter()
            .find(|(_, row)| row["running"] == true)
            .unwrap()
            .0;
        let linked = running - 1;
        assert_eq!(rows[&linked]["restorable"], true, "before the link");
        let store = dir.path().join("state/generations");
        let directory = store.join(linked.to_string());
        let copy = dir.path().join("copy");
        std::fs::rename(&directory, &copy).unwrap();
        std::os::unix::fs::symlink(&copy, &directory).unwrap();

        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&linked]["restorable"], false, "{:?}", rows[&linked]);
        assert_eq!(rows[&(linked - 1)]["restorable"], true, "control");
        let difference = format!("/api/revisions/{linked}/difference");
        let (status, body) = call(&router, get(&difference)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let rollback = signed()
            .method("POST")
            .uri(format!("/api/revisions/{linked}/rollback"))
            .header("if-match", rows[&running]["tag"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, rollback).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("symbolic link"),
            "{body}"
        );
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&running]["running"], true, "{:?}", rows[&running]);
        assert_eq!(
            rows.values().filter(|row| row["running"] == true).count(),
            1
        );
    }

    /// A listing of `generations/` that fails answers 500 `storage`, not a page where every row
    /// reads `restorable` false. Control: the same read with the mode back answers 200.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listing_of_the_kept_generations_that_fails_answers_500() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let store = dir.path().join("state/generations");
        let mode = std::fs::metadata(&store).unwrap().permissions();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&store).is_ok() {
            // Running as root. Nothing here can be asserted.
            std::fs::set_permissions(&store, mode).unwrap();
            return;
        }
        let response = router.clone().oneshot(get("/api/revisions")).await.unwrap();
        std::fs::set_permissions(&store, mode).unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/storage", "{problem}");
        assert_eq!(
            problem["title"],
            "The kept configurations could not be listed"
        );
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// Each row names what it changed, a refused one too, by file and setting. A row whose ledger
    /// holds nothing for it, as a row from before migration 16, has no `changed` key, not `null`.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn each_row_names_what_it_changed() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let rows = history_by_revision(&router).await;
        let named = serde_json::json!({"files": [
            {"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}
        ]});
        let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["changed"], named, "{refused:?}");
        let running = rows.values().find(|row| row["running"] == true).unwrap();
        assert_eq!(running["changed"], named, "{running:?}");

        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        ledger
            .lock_for_tests()
            .execute("UPDATE commands SET changes = NULL", [])
            .unwrap();
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("changed"), "{body}");
    }

    /// The state and the record of a row decide too: a kept row that says `failed` reads false,
    /// and the same row at `received`, with its record, reads true. A row with a directory and no
    /// record reads false, and so does a refused change, which made no generation.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn restorable_needs_a_record_and_a_row_that_did_not_fail() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let rows = history_by_revision(&router).await;
        let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["restorable"], false);
        assert_eq!(rows[&2]["restorable"], true, "control: {:?}", rows[&2]);

        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let id = tadoru_core::CommandId::new(rows[&2]["command"].as_str().unwrap().to_owned());
        let id = id.unwrap();
        let set = |state| {
            ledger
                .set_state(&id, state, None, UnixSeconds::new(200))
                .unwrap()
        };
        set(tadoru_core::CommandState::Failed);
        assert_eq!(history_by_revision(&router).await[&2]["restorable"], false);
        set(tadoru_core::CommandState::Received);
        assert_eq!(history_by_revision(&router).await[&2]["restorable"], true);

        // The record decides too: one that does not parse, and the record of revision 3 on the row
        // of revision 2, each read false. Control: its own record back reads true.
        let own = ledger
            .by_revision(Revision::new(2))
            .unwrap()
            .unwrap()
            .generation
            .unwrap();
        let other = ledger
            .by_revision(Revision::new(3))
            .unwrap()
            .unwrap()
            .generation
            .unwrap();
        for (record, restorable) in [
            (b"not a record".to_vec(), false),
            (other, false),
            (own, true),
        ] {
            ledger.stage_again_for_tests(&id, &record);
            let rows = history_by_revision(&router).await;
            assert_eq!(rows[&2]["state"], "staged");
            assert_eq!(rows[&2]["restorable"], restorable, "{:?}", rows[&2]);
        }

        let bare = tadoru_core::CommandId::new("no-record".to_owned()).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        ledger
            .record(&bare, &api, "a change", UnixSeconds::new(300))
            .unwrap();
        let rows = history_by_revision(&router).await;
        let newest = *rows.keys().next_back().unwrap();
        std::fs::create_dir(
            dir.path()
                .join("state/generations")
                .join(newest.to_string()),
        )
        .unwrap();
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&newest]["state"], "received");
        assert_eq!(rows[&newest]["restorable"], false);
    }

    /// A rollback agrees with `restorable`. A change that fails after its stage, with a pointer
    /// that cannot be written, leaves a kept row with its record that says `failed`. It reads
    /// `restorable` false, and a rollback to it answers 422 with the words "failed, so a rollback
    /// cannot reach it". So does a change refused before its stage. Control: the same kept row at
    /// `received` reads true, and the rollback to it applies.
    #[tokio::test]
    async fn a_rollback_to_a_failed_row_is_refused_as_restorable_says() {
        use std::sync::atomic::Ordering;
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        let (dir, state, _, _, writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
        drop(writer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pointer = dir.path().join("state/generations/current");
        hold.pointer_in_the_way.store(true, Ordering::SeqCst);
        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "the pointer cannot be written: {body}"
        );
        assert!(
            !hold.pointer_in_the_way.load(Ordering::SeqCst),
            "the check ran"
        );
        std::fs::remove_dir_all(&pointer).unwrap();
        std::fs::write(&pointer, "2\n").unwrap();
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let staged = ledger.by_revision(Revision::new(3)).unwrap().unwrap();
        assert_eq!(staged.state, tadoru_core::CommandState::Failed);
        assert!(staged.generation.is_some(), "the stage recorded it");
        assert!(
            dir.path().join("state/generations/3").is_dir(),
            "the stage kept it"
        );
        let id = staged.id;
        let rollback = |revision: u64, tag: &str| {
            signed()
                .method("POST")
                .uri(format!("/api/revisions/{revision}/rollback"))
                .header("if-match", tag)
                .body(Body::empty())
                .unwrap()
        };
        let rows = history_by_revision(&router).await;
        let tag = |rows: &std::collections::BTreeMap<u64, serde_json::Value>| {
            let running = rows.values().find(|row| row["running"] == true).unwrap();
            running["tag"].as_str().unwrap().to_owned()
        };
        let refused = *rows
            .iter()
            .find(|(revision, row)| **revision != 3 && row["state"] == "failed")
            .unwrap()
            .0;
        for revision in [3, refused] {
            assert_eq!(rows[&revision]["state"], "failed", "{:?}", rows[&revision]);
            assert_eq!(
                rows[&revision]["restorable"], false,
                "{:?}",
                rows[&revision]
            );
            let running = tag(&history_by_revision(&router).await);
            let (status, body) = call(&router, rollback(revision, &running)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
            assert_eq!(problem["title"], "The configuration would not be valid");
            assert_eq!(
                problem["detail"],
                format!("revision {revision} failed, so a rollback cannot reach it")
            );
            assert_eq!(problem["setting"], "payload", "{body}");
            assert_eq!(problem["file"], format!("generations/{revision}"), "{body}");
        }

        // Control: the same row at `received` reads true, and the rollback to it applies. A
        // change comes first, so the rollback is not the one that the same tag already refused.
        ledger
            .set_state(
                &id,
                tadoru_core::CommandState::Received,
                None,
                UnixSeconds::new(300),
            )
            .unwrap();
        call(&router, patch(r#"{"max_retries":5}"#)).await;
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
        let (status, body) = call(&router, rollback(3, &tag(&rows))).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// A change refused past its stage, whose `failed` the ledger did not take, keeps its row at
    /// `staged`. Its revision never ran, so the row reads `restorable` false, and the difference
    /// and the rollback answer the 422 of a row that failed. Control: a change that ran, whose
    /// `activated` the ledger did not take, stays at `staged` too. Once a later change overtakes it,
    /// it reads true, and the rollback to it applies, as before.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_row_whose_refusal_was_not_written_is_not_restorable() {
        use std::sync::atomic::Ordering;
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        let (dir, state, _, _, writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
        drop(writer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let refuse = |to: &str| {
            let sql = format!(
                "CREATE TRIGGER refuse_{to} BEFORE UPDATE OF state ON commands \
                 WHEN NEW.state = '{to}' \
                 BEGIN SELECT RAISE(ABORT, 'the write of {to} fails, for a test'); END"
            );
            ledger.lock_for_tests().execute(&sql, []).unwrap();
        };
        let allow = |to: &str| {
            let sql = format!("DROP TRIGGER refuse_{to}");
            ledger.lock_for_tests().execute(&sql, []).unwrap();
        };
        let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Revision 3 runs, and its row stays at `staged`.
        refuse("activated");
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        allow("activated");
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
        assert_eq!(rows[&3]["running"], true, "{:?}", rows[&3]);

        // Revision 4 is refused after its stage, and its row stays at `staged`.
        let pointer = dir.path().join("state/generations/current");
        refuse("failed");
        hold.pointer_in_the_way.store(true, Ordering::SeqCst);
        let (status, body) = call(&router, patch(r#"{"max_retries":5}"#)).await;
        allow("failed");
        assert_ne!(
            status,
            StatusCode::OK,
            "the pointer cannot be written: {body}"
        );
        assert!(
            !hold.pointer_in_the_way.load(Ordering::SeqCst),
            "the check ran"
        );
        std::fs::remove_dir_all(&pointer).unwrap();
        std::fs::write(&pointer, "3\n").unwrap();
        let unwritten = ledger.by_revision(Revision::new(4)).unwrap().unwrap();
        assert_eq!(unwritten.state, tadoru_core::CommandState::Staged);
        assert!(unwritten.generation.is_some(), "the stage recorded it");
        assert!(
            !dir.path().join("state/generations/4").exists(),
            "the generation that never ran is deleted"
        );

        // Revision 5 overtakes both.
        let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&5]["running"], true, "{:?}", rows[&5]);
        assert_eq!(rows[&4]["state"], "staged", "{:?}", rows[&4]);
        assert_eq!(rows[&4]["restorable"], false, "{:?}", rows[&4]);
        assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
        assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
        let tag = rows[&5]["tag"].as_str().unwrap().to_owned();

        let refused = |body: &str| {
            let problem: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
            assert_eq!(
                problem["detail"], "revision 4 failed, so a rollback cannot reach it",
                "{body}"
            );
            assert_eq!(problem["file"], "generations/4", "{body}");
            assert_eq!(problem["setting"], "payload", "{body}");
        };
        let (status, body) = call(&router, get("/api/revisions/4/difference")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        refused(&body);
        let rollback = |revision: u64| {
            signed()
                .method("POST")
                .uri(format!("/api/revisions/{revision}/rollback"))
                .header("if-match", tag.as_str())
                .body(Body::empty())
                .unwrap()
        };
        let (status, body) = call(&router, rollback(4)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        refused(&body);

        // Control: the rollback to the revision that ran applies.
        let (status, body) = call(&router, rollback(3)).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// A `PUT` is the file's text, and it replaces the whole file. So what the
    /// body leaves out goes back to the default, comments included. That is the
    /// difference from `PATCH`, and it is why a client that means to change one
    /// setting uses the other one.
    #[tokio::test]
    async fn a_put_replaces_the_whole_file() {
        let (_dir, router, manager) = served();
        call(&router, patch(r#"{"max_retries":9}"#)).await;

        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .header("content-type", "text/plain")
            .body(Body::from("latency_alpha = 30\n"))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("latency_alpha = 30"), "{text}");
        assert!(
            !text.contains("max_retries"),
            "the replaced setting stayed: {text}"
        );
    }

    /// Text that is not a config file is refused with the line, which is the part
    /// a person needs to fix it.
    #[tokio::test]
    async fn a_put_of_text_that_is_not_a_config_file_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .body(Body::from("this is not TOML at all"))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(problem["line"].is_number(), "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A, then B, then A again is three changes. The derived identifier carries
    /// the revision that is running, so the last one is not read as a repeat of
    /// the first. Without that, the third change silently did not happen.
    #[tokio::test]
    async fn the_same_change_twice_with_another_in_between_applies_three_times() {
        let (_dir, router, manager) = served();

        let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let (middle, _) = call(&router, patch(r#"{"max_retries":5}"#)).await;
        let (last, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(
            (first, middle, last),
            (StatusCode::OK, StatusCode::OK, StatusCode::OK)
        );

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 4, "the third change was read as a repeat: {body}");
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 4"), "{text}");
    }

    /// Without a key and without `If-Match`, the same change sent twice applies
    /// twice. The server cannot tell a retry from somebody asking for the same
    /// thing again, and the header is how a client says which it is. What it must
    /// not do is answer the second one as though it were the first, which is what
    /// the test above is about.
    #[tokio::test]
    async fn the_same_change_twice_makes_one_revision() {
        let (_dir, router, manager) = served();
        let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let (second, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;

        assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
        // The second one changed nothing, so it spent no revision number. Not because of
        // the identifier, which differs without a key: because the content it would
        // write is the content that is running. The answer
        // names the revision holding the change either way, which is what a retry after
        // a timeout needs to read.
        assert!(
            body.contains("\"revision\":2"),
            "the second answer does not name the revision that holds the change: {body}"
        );
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 2);
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 4"), "{text}");

        // A different change is a change, and it is the next revision.
        call(&router, patch(r#"{"max_retries":5}"#)).await;
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// With `If-Match`, a retry of a change that was applied gets the first
    /// attempt's answer rather than a second application. The revision is in the
    /// derived identifier, so the two attempts are one command. That is the
    /// protection a client gets without choosing a key.
    #[tokio::test]
    async fn with_if_match_a_retry_cannot_apply_twice() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let against = || patch_against(&tag, r#"{"max_retries":4}"#);

        let (first, first_body) = call(&router, against()).await;
        let (second, second_body) = call(&router, against()).await;

        assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
        assert_eq!(first_body, second_body, "the retry got a different answer");
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A body this server cannot read answers with a problem document.
    ///
    /// Every failure a handler raises is `application/problem+json`,
    /// and an extractor's refusal used to be the exception: a bare status and a line of
    /// text, which a client matching on the problem type cannot use. Found by review.
    #[tokio::test]
    async fn an_unreadable_body_is_a_problem_document() {
        let (_dir, router, _manager) = served();

        // A route with no credential, refused by the extractor.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unreadable-body"), "{body}");

        // The same route with no content type at all.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .body(Body::from(r#"{"user":"a","password":"b"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(body.contains("wrong-content-type"), "{body}");

        // A route that needs a credential says 401 first, and says nothing about the
        // body: a caller told their content type is wrong has learned the route is there.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/accounts")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("unreadable-body"), "{body}");

        // With a credential, the same body names what is wrong with it.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("unreadable-body"), "{body}");
        assert!(
            body.contains("role"),
            "the detail does not name the field: {body}"
        );

        // And a `PUT` of a file, with bytes that are not text. A `PUT` takes any
        // content type, and this one is refused for its bytes rather than its label.
        let (status, body) = call(
            &router,
            signed()
                .method("PUT")
                .uri("/api/server")
                .body(Body::from(vec![0xff, 0xfe, 0xfd]))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unreadable-body"), "{body}");

        // A `PATCH` of the same file takes JSON, so it needs the type that says so.
        // The route declares this answer, and review found the declaration true of
        // every other JSON route and not of this one.
        let (status, body) = call(
            &router,
            signed()
                .method("PATCH")
                .uri("/api/server")
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(body.contains("wrong-content-type"), "{body}");
    }

    /// A keyed change is recorded even when it writes what is already there.
    ///
    /// A key promises exact replay, and a command that was never recorded cannot keep
    /// that promise: after the content moved on, the same key would apply rather than
    /// answer with the first outcome. So the no-op rule is asked for by a caller without
    /// a key, and a keyed request spends its revision.
    /// Found by review.
    #[tokio::test]
    async fn a_keyed_change_is_recorded_even_when_it_changes_nothing() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .uri("/api/server")
                .header("idempotency-key", "the-same-key")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap()
        };

        let (first, first_body) = call(&router, keyed()).await;
        assert_eq!(first, StatusCode::OK);
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // The same value again, under the same key: the first outcome, from the ledger.
        let (second, second_body) = call(&router, keyed()).await;
        assert_eq!(second, StatusCode::OK);
        assert_eq!(first_body, second_body, "the replay got a different answer");
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // And again after the content moved away. The ledger still answers, because the
        // key is what the command is filed under.
        call(&router, patch(r#"{"max_retries":9}"#)).await;
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        let (third, third_body) = call(&router, keyed()).await;
        assert_eq!(third, StatusCode::OK);
        assert_eq!(
            third_body, first_body,
            "a replay after the content moved applied instead of answering"
        );
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(3),
            "the replay spent a revision"
        );
    }

    /// One key cannot answer for two different changes. A client that reuses a key
    /// by mistake used to be told its second change was applied when the first one
    /// was.
    #[tokio::test]
    async fn one_key_does_not_answer_for_another_change() {
        let (_dir, router, manager) = served();
        let keyed = |body: &str| {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "reused")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        call(&router, keyed(r#"{"max_retries":4}"#)).await;
        let (status, body) = call(&router, keyed(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(
            text.contains("max_retries = 6"),
            "the second change was lost: {text}"
        );
    }

    /// An empty key is refused rather than treated as no key, because a client
    /// sending one believes it is protected and it would not be.
    #[tokio::test]
    async fn an_empty_idempotency_key_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("idempotency-key", "   ")
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap();

        let (status, _) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A read carries the revision it answered from, which is the value the client
    /// sends back in `If-Match`. Without it a client has to read the revision from
    /// somewhere else, and that races with whatever is changing the configuration.
    #[tokio::test]
    async fn a_read_carries_the_revision_as_an_entity_tag() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let record = tag.trim_matches('"').strip_prefix("1.").unwrap();
        assert_eq!(record.len(), 32, "{tag}");
        for path in ["/api/server", "/api/node", "/api/blocking", "/api/clients"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(
                response.headers().get("etag").unwrap(),
                tag.as_str(),
                "{path} answered without the revision it answered from and its record"
            );
        }
        // A read of state that moves with no new revision carries no tag.
        for path in ["/api/health", "/api/blocking/sources"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.headers().get("etag"), None, "{path}");
        }

        // And the tag a read gives is a tag a change is accepted against.
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `name` of `node.toml` has no default in the file, so a read answers null for it, as for
    /// `root_hints`. A write through the command path names the node, and a name that breaks the
    /// rule is refused with the setting named.
    #[tokio::test]
    async fn the_name_of_the_node_reads_null_until_a_write_names_it() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.info = Some(std::sync::Arc::new(crate::info::Process {
            version: "0.1.0",
            build: None,
            started: crate::info::Started::now(),
            host_name: Some("host-a".to_owned()),
            update: None,
        }));
        let router = crate::testing::router(state, crate::Door::Socket);
        let node = |body: &str| {
            signed()
                .method("PATCH")
                .uri("/api/node")
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap()
        };
        let (status, body) = call(&router, get("/api/node")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read.get("name"), Some(&serde_json::Value::Null), "{body}");

        let (status, body) = call(&router, node(r#"{"name": "dns 1"}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("is not a name of a node"), "{body}");
        let (_, body) = call(&router, get("/api/info")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["node"], "host-a", "{body}");

        let (status, body) = call(&router, node(r#"{"name": "dns1"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&router, get("/api/node")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["name"], "dns1", "{body}");
        let (_, body) = call(&router, get("/api/info")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["node"], "dns1", "{body}");
    }

    /// `Applied` and `GET /api/info` name each setting of the running revision that waits for a
    /// restart, against what the process serves, and leave the list out while none waits. A repeat
    /// of a keyed change answers the list of now too.
    #[tokio::test]
    async fn a_change_names_what_waits_for_a_restart() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.info = Some(std::sync::Arc::new(crate::info::Process {
            version: "0.1.0",
            build: None,
            started: crate::info::Started::now(),
            host_name: None,
            update: None,
        }));
        // What a process that started with the running revision serves, with one UDP worker on
        // each address.
        let node = state.live.snapshot().node.clone();
        state.serving = Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            tadoru_core::Serving {
                metrics: node.metrics_listen(),
                udp_workers: node.listen().iter().map(|at| (at.address(), 1)).collect(),
                devices: tadoru_core::ListenList::ALL
                    .into_iter()
                    .flat_map(|list| {
                        node.listen_list(list)
                            .iter()
                            .map(move |at| ((list, at.address()), at.device().cloned()))
                    })
                    .collect(),
                clock_grace: node.clock_grace(),
                telemetry: Some(node.telemetry_served()),
            },
        )));
        let router = crate::testing::router(state, crate::Door::Socket);
        let change = |body: &str, key: Option<&str>| {
            let mut request = signed()
                .method("PATCH")
                .uri("/api/node")
                .header("content-type", "application/json");
            if let Some(key) = key {
                request = request.header("idempotency-key", key);
            }
            request.body(Body::from(body.to_owned())).unwrap()
        };
        let waiting = |body: &str| {
            let read: serde_json::Value = serde_json::from_str(body).unwrap();
            read.get("waits_for_restart").cloned()
        };

        // The running revision asks for one worker per core, so the first change asks for the one
        // worker that runs.
        let (status, body) = call(&router, change(r#"{"udp_workers": 1}"#, None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), None, "the count that runs: {body}");

        let (status, body) = call(&router, change(r#"{"name": "dns1"}"#, None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            waiting(&body),
            None,
            "a change that applies at once: {body}"
        );
        let (_, body) = call(&router, get("/api/info")).await;
        assert_eq!(waiting(&body), None, "{body}");

        let more = r#"{"udp_workers": 2}"#;
        let named = Some(serde_json::json!(["udp_workers"]));
        let (status, body) = call(&router, change(more, Some("one"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), named, "{body}");
        let (status, body) = call(&router, change(more, Some("one"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), named, "a repeat: {body}");
        let (_, body) = call(&router, get("/api/info")).await;
        assert_eq!(waiting(&body), named, "{body}");
        let (_, body) = call(&router, get("/api/health")).await;
        assert!(!body.contains("waits_for_restart"), "{body}");
    }

    /// The row of the running revision in `/api/revisions` carries the tag that a read of the
    /// configuration carries, and a change against it applies. A refused change has no tag.
    #[tokio::test]
    async fn the_running_row_carries_the_tag_of_a_read() {
        let (_dir, router, _manager) = served();
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let response = router.clone().oneshot(get("/api/server")).await.unwrap();
        let read = response.headers()["etag"].to_str().unwrap().to_owned();
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = rows.as_array().unwrap();
        let running = rows.iter().find(|row| row["revision"] == 1).unwrap();
        assert_eq!(running["tag"], read.as_str(), "{body}");
        let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
        assert!(refused.get("tag").is_none(), "{body}");
        let (status, body) = call(&router, patch_against(&read, r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A keyed change that applied gets its first answer from a retry of its key, whatever tag the
    /// retry sends: the ledger answers a repeat before the tag is compared.
    #[tokio::test]
    async fn a_keyed_retry_gets_its_first_answer_whatever_its_tag() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let keyed = |tag: &str| {
            let mut request = patch_against(tag, r#"{"max_retries":4}"#);
            request
                .headers_mut()
                .insert("idempotency-key", "the-one".parse().unwrap());
            request
        };
        let (first, first_body) = call(&router, keyed(&tag)).await;
        assert_eq!(first, StatusCode::OK, "{first_body}");
        for retry in ["\"1\"", "W/\"1\"", tag.as_str()] {
            let (status, body) = call(&router, keyed(retry)).await;
            assert_eq!((status, &body), (first, &first_body), "{retry}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A read answers the change once it is applied, which is the whole promise of
    /// reading from the snapshot rather than from the files.
    #[tokio::test]
    async fn a_read_answers_the_change_that_was_applied() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":6}"#)).await;

        let (status, body) = call(&router, get("/api/server")).await;
        assert_eq!(status, StatusCode::OK);
        let settings: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(settings["max_retries"], 6, "{body}");

        let (_, health) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&health).unwrap();
        assert_eq!(health["revision"], 2);
    }

    /// Every method the schema documents is a method the router accepts, and every
    /// other method on those paths is refused. The path list above cannot catch a
    /// route added with a method nobody documented, and this does.
    #[tokio::test]
    async fn the_schema_and_the_router_agree_about_methods() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();

        for path in PATHS {
            let documented = document["paths"][path]
                .as_object()
                .expect("a documented path")
                .keys()
                .map(|method| method.to_uppercase())
                .collect::<Vec<String>>();

            for method in [
                "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
            ] {
                // axum answers HEAD wherever it answers GET, without an entry of
                // its own. A test that did not know that would call the router
                // wrong rather than the schema.
                let expected = if method == "HEAD" {
                    documented.contains(&String::from("GET"))
                } else {
                    documented.contains(&method.to_string())
                };
                let request = signed()
                    .method(method)
                    .uri(path.replace("{revision}", "1"))
                    .body(Body::empty())
                    .unwrap();
                let status = router.clone().oneshot(request).await.unwrap().status();
                let refused = status == StatusCode::METHOD_NOT_ALLOWED;

                assert_eq!(
                    expected, !refused,
                    "{method} {path} is served and documented differently"
                );
            }
        }
    }

    /// `ROUTES` and the operations of the OpenAPI document match, method and path, in both
    /// directions. A second method on a path that is already there changes nothing in `PATHS`,
    /// so this is the test that holds such a method to a row of what it needs.
    #[tokio::test]
    async fn every_operation_of_the_schema_has_a_row_of_what_it_needs() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();

        let mut documented: Vec<(String, String)> = Vec::new();
        for (path, operations) in document["paths"].as_object().expect("paths") {
            for method in operations.as_object().expect("operations").keys() {
                documented.push((method.to_uppercase(), path.clone()));
            }
        }
        let rows: Vec<(String, String)> = crate::guard::ROUTES
            .iter()
            .map(|route| (route.method.to_string(), String::from(route.path)))
            .collect();
        for operation in &documented {
            assert!(
                rows.contains(operation),
                "{operation:?} is documented and has no row"
            );
        }
        for row in &rows {
            assert!(
                documented.contains(row),
                "{row:?} has a row and is not documented"
            );
        }
    }

    /// Every 405 carries `Allow` with the methods that the path takes, `OPTIONS` included,
    /// on an open path and on a protected one (RFC 9110 section 15.5.6). The methods that the
    /// path takes come from the router itself: each method that does not answer 405.
    #[tokio::test]
    async fn every_405_names_the_methods_of_its_path() {
        let (_dir, router, _) = served();
        let all = [
            "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
        ];
        // `PATHS` holds `/api/accounts/history`, a fixed path that also matches the template
        // `/api/accounts/{account}`, and an empty `{id}` reaches its route too.
        let mut paths: Vec<String> = PATHS
            .iter()
            .map(|path| path.replace('{', "x").replace('}', ""))
            .collect();
        paths.push(String::from("/api/zones//records"));
        for path in &paths {
            let mut answers = Vec::new();
            for method in all {
                let request = signed()
                    .method(method)
                    .uri(path.as_str())
                    .body(Body::empty())
                    .unwrap();
                answers.push((method, router.clone().oneshot(request).await.unwrap()));
            }
            let taken: Vec<&str> = answers
                .iter()
                .filter(|(_, answer)| answer.status() != StatusCode::METHOD_NOT_ALLOWED)
                .map(|(method, _)| *method)
                .collect();
            for (method, answer) in &answers {
                if answer.status() != StatusCode::METHOD_NOT_ALLOWED {
                    continue;
                }
                // RFC 9110 gives `Allow` no order, so the two are compared as sets.
                let mut allow: Vec<&str> = answer
                    .headers()
                    .get("allow")
                    .map(|value| value.to_str().unwrap().split(", ").collect())
                    .unwrap_or_default();
                allow.sort_unstable();
                let mut expected = taken.clone();
                expected.sort_unstable();
                assert_eq!(allow, expected, "{method} {path}");
            }
        }
    }

    /// The answer of the probe of the door: which door the request came through.
    pub(super) async fn the_door(crate::FromDoor(door): crate::FromDoor) -> String {
        format!("{door:?}")
    }

    /// The real router of each door inserts that door into every request, over any door that the
    /// request already carries. A 405 through it reads the door too, and answers.
    #[tokio::test]
    async fn the_router_of_each_door_names_its_door() {
        let (_dir, state, _, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let mut request = Request::builder()
                .uri("/api/door")
                .body(Body::empty())
                .unwrap();
            // A door that something before the router put in, which the router replaces.
            request.extensions_mut().insert(crate::Door::Socket);
            let answer = router.clone().oneshot(request).await.unwrap();
            let body = axum::body::to_bytes(answer.into_body(), 64).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&body), format!("{door:?}"));

            let request = Request::builder()
                .method("OPTIONS")
                .uri("/api/server")
                .body(Body::empty())
                .unwrap();
            let answer = router.oneshot(request).await.unwrap();
            assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED, "{door:?}");
        }
    }

    /// A router built without the layer of its door answers 500 to a handler that reads the
    /// door, and never reads as the socket.
    #[tokio::test]
    async fn a_request_with_no_door_fails_closed() {
        async fn door(crate::FromDoor(door): crate::FromDoor) -> String {
            format!("{door:?}")
        }
        let doorless: Router = Router::new().route("/door", axum::routing::get(door));
        let answer = doorless
            .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let with = Router::new()
            .route("/door", axum::routing::get(door))
            .layer(axum::Extension(crate::Door::Api));
        let answer = with
            .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Api");
    }

    /// A replay of a change that was refused says it was refused, and carries the
    /// reason. The audit row records the reason and not the status the first
    /// attempt was given, so this is deliberately not that status.
    #[tokio::test]
    async fn a_replay_of_a_refused_change_says_it_was_refused() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "the-bad-one")
                .body(Body::from(r#"{"max_retries":900}"#))
                .unwrap()
        };

        let (first, first_body) = call(&router, keyed()).await;
        assert_eq!(first, StatusCode::UNPROCESSABLE_ENTITY, "{first_body}");

        let (again, body) = call(&router, keyed()).await;
        assert_eq!(again, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/already-refused");
        assert!(
            problem["detail"].as_str().unwrap().contains("0 to 10"),
            "{body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// Two clients sending the same change against the same revision at the same
    /// time are one command. They asked for one thing and both are told it is
    /// applied, which is the answer both wanted.
    #[tokio::test]
    async fn two_clients_asking_for_one_change_get_one_revision() {
        let (_dir, router, manager) = served();
        let send = || {
            let router = router.clone();
            async move { call(&router, patch(r#"{"max_retries":4}"#)).await }
        };

        let (left, right) = tokio::join!(send(), send());
        assert_eq!(left.0, StatusCode::OK, "{}", left.1);
        assert_eq!(right.0, StatusCode::OK, "{}", right.1);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "one change became two revisions"
        );
    }

    /// Without credentials, nothing but liveness and the schema answers. A
    /// management interface that answers a stranger is the failure this whole file
    /// exists to prevent.
    #[tokio::test]
    async fn a_request_without_credentials_is_refused() {
        let (_dir, router, manager) = served();
        let bare = |method: &str, path: &str| {
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap()
        };

        for (method, path) in [
            ("GET", "/api/server"),
            ("GET", "/api/node"),
            ("GET", "/api/revisions"),
            ("GET", "/api/tokens"),
            ("PATCH", "/api/server"),
            ("PUT", "/api/node"),
            ("POST", "/api/tokens"),
            ("POST", "/api/revisions/1/rollback"),
            ("DELETE", "/api/tokens/abc"),
            ("GET", "/api/accounts"),
            ("POST", "/api/accounts"),
            ("PATCH", "/api/accounts/alice"),
            ("DELETE", "/api/accounts/alice"),
            ("GET", "/api/accounts/history"),
            ("GET", "/api/clients"),
        ] {
            let (status, body) = call(&router, bare(method, path)).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path} answered a stranger: {body}"
            );
        }

        // Liveness and the schema are open, because a monitoring system has to be
        // able to ask whether the server is up.
        for path in ["/api/health", "/api/openapi.json"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(call(&router, request).await.0, StatusCode::OK, "{path}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A token that does not exist, or one whose account is gone, is not a way in.
    /// The account and what proves it are one row, so a token that names a row which
    /// is not there names nobody.
    #[tokio::test]
    async fn a_token_that_names_nobody_is_refused() {
        let (_dir, router, _) = served();
        let with = |token: &str| {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };

        assert_eq!(
            call(&router, with("nosuch.0011223344")).await.0,
            StatusCode::UNAUTHORIZED
        );
        // The right identifier and the wrong secret is refused as well, which is
        // what the stored hash is for.
        let (id, _) = crate::testing::TOKEN.split_once('.').unwrap();
        assert_eq!(
            call(&router, with(&format!("{id}.0011223344"))).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A viewer reads and changes nothing, and the refusal is 403: the caller is
    /// known and not allowed, which a 404 would hide.
    #[tokio::test]
    async fn a_viewer_cannot_change_a_setting() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (read, _) = call(&router, get("/api/server")).await;
        assert_eq!(read, StatusCode::OK, "a viewer reads");

        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            problem["detail"].as_str().unwrap().contains("viewer"),
            "{body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// An operator changes settings and not who exists. That is the whole
    /// difference between the two roles.
    #[tokio::test]
    async fn an_operator_cannot_change_who_exists() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (setting, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(setting, StatusCode::OK, "{body}");

        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"viewer"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // And reading who exists is an administrator's business too: a role is a
        // fact about somebody else.
        assert_eq!(
            call(&router, get("/api/accounts")).await.0,
            StatusCode::FORBIDDEN
        );
        // The setting change was a revision. The refused account change was not one
        // at all, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// An administrator adds somebody. The new account has no password, and adding
    /// it is not a configuration change.
    #[tokio::test]
    async fn an_administrator_adds_somebody() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"bob","role":"viewer","display":"Bob"}"#,
            ))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let made: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(made["role"], "viewer");
        assert_eq!(made["can_log_in"], false);
        assert!(!made["id"].as_str().unwrap().is_empty());

        let (_, read) = call(&router, get("/api/accounts")).await;
        let accounts: serde_json::Value = serde_json::from_str(&read).unwrap();
        let bob = accounts
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "bob")
            .expect("bob is listed");
        assert_eq!(bob["display"], "Bob");
        // Nothing a read answers with proves an identity.
        for word in ["password", "argon2", "verifier"] {
            assert!(!read.contains(word), "{word} is in the answer: {read}");
        }

        // And no revision, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(1));

        // The change is in the accounts' own history instead.
        let (_, history) = call(&router, get("/api/accounts/history")).await;
        assert!(history.contains("\"action\":\"create\""), "{history}");
        assert!(history.contains("\"name\":\"bob\""), "{history}");
    }

    /// A role the server does not know is refused, so a typo cannot decide what
    /// somebody may do.
    #[tokio::test]
    async fn a_role_that_does_not_exist_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"superuser"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("superuser"), "{body}");
        assert!(
            body.contains("admin"),
            "the refusal lists the roles: {body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A token is shown once, works, and stops working when it is revoked.
    #[tokio::test]
    async fn a_token_is_shown_once_and_revoked_by_deletion() {
        let (_dir, router, _) = served();

        let request = signed()
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"label":"a script"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = created["token"].as_str().expect("the token").to_string();
        let id = created["id"].as_str().expect("the identifier").to_string();

        // It works.
        let with_new = || {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(call(&router, with_new()).await.0, StatusCode::OK);

        // The list carries the label and never the token.
        let (_, listed) = call(&router, get("/api/tokens")).await;
        assert!(listed.contains("a script"), "{listed}");
        assert!(
            !listed.contains(&token),
            "the list carried the token itself"
        );

        // And revoking it stops it at once.
        let request = signed()
            .method("DELETE")
            .uri(format!("/api/tokens/{id}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, request).await.0, StatusCode::NO_CONTENT);
        assert_eq!(call(&router, with_new()).await.0, StatusCode::UNAUTHORIZED);
    }

    /// The setup token creates the first administrator, once. The second attempt
    /// fails, the identity is in `users.toml`, the verifier is not, and the file in
    /// the state root is gone.
    #[tokio::test]
    async fn the_setup_token_works_once() {
        let (dir, state, manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let redeem = |token: String| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token,
                        "user": "alice",
                        "password": "a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let (status, body) = call(&router, redeem(token.expose().to_string())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let identity: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(identity["user"], "alice");
        assert_eq!(identity["role"], "admin");

        // Once. A spent token is gone rather than something to retry.
        let (again, body) = call(&router, redeem(token.expose().to_string())).await;
        assert_eq!(again, StatusCode::UNAUTHORIZED, "{body}");

        // The identity and the verifier are one row, and one transaction made both.
        // Nothing about the account is in the configuration.
        let account = auth.account_named("alice").unwrap().expect("the account");
        assert_eq!(account.role, Role::Admin);
        assert!(account.can_log_in());
        let revision = manager.generations().current().unwrap().unwrap();
        let files = manager.files_of(revision).unwrap();
        assert!(
            !files.contains_key(&PathBuf::from("users.toml")),
            "the configuration carries an account file"
        );

        // And the first account's own history says where it came from.
        let history = auth.account_changes(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].actor, state::AccountChange::SETUP);
        assert_eq!(history[0].name, "alice");

        // And the file in the state root goes with the token.
        assert!(
            !crate::setup::path(&dir.path().join("state")).exists(),
            "the setup token file stayed"
        );
    }

    /// Two requests carrying one valid token make one administrator, not two.
    ///
    /// Both pass the token check, because that check is a read. The identity is
    /// written under the write path's lock, and the second one finds the first
    /// already there. Without that check the loser answered a refusal and left an
    /// administrator in `users.toml` that nobody has a credential for. Found by
    /// review.
    #[tokio::test]
    async fn two_requests_with_one_token_make_one_administrator() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // Both at once, which is the case the lock is for. Sequential requests are
        // refused by the spent token alone and prove nothing about the race.
        let alice = {
            let (router, token) = (router.clone(), token.clone());
            tokio::spawn(async move { call(&router, redeem_as(&token, "alice")).await })
        };
        let bob = {
            let (router, token) = (router.clone(), token.clone());
            tokio::spawn(async move { call(&router, redeem_as(&token, "bob")).await })
        };
        let (alice, bob) = (alice.await.unwrap(), bob.await.unwrap());

        // Exactly one of them wins, whichever got the lock first.
        let winners = [&alice, &bob]
            .iter()
            .filter(|(status, _)| *status == StatusCode::OK)
            .count();
        assert_eq!(winners, 1, "alice: {alice:?}, bob: {bob:?}");

        // And only the winner has an account. The loser answered a refusal, and one
        // transaction is what makes that true rather than a lock alone.
        let made = ["alice", "bob"]
            .iter()
            .filter(|name| auth.account_named(name).unwrap().is_some())
            .count();
        assert_eq!(made, 1, "two accounts were made from one token");
    }

    /// An administrator who can already log in refuses a setup, even with a usable
    /// token. Both halves are the condition: the role and a credential.
    #[tokio::test]
    async fn setup_is_refused_once_somebody_can_administer() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let store = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // An administrator who can log in: the role, and a verifier a password can
        // really be checked against. Text that is not one was enough while the store
        // asked whether a row existed, and it stands for the opposite now: a row
        // nobody can log in as is what a setup token mends. Found by review.
        let verifier =
            tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase"))
                .unwrap();
        store
            .create_account(
                "alice",
                Role::Admin,
                None,
                Some(&verifier),
                &state::Actor::nobody("test"),
                UnixSeconds::new(1000),
            )
            .unwrap();

        let (status, body) = call(&router, redeem_as(&token, "bob")).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(
            store.account_named("bob").unwrap().is_none(),
            "bob was made anyway"
        );
    }

    /// And the recovery path still works: a name holding the role with no credential
    /// is a server nobody can administer, which is exactly when a fresh token is
    /// written. Refusing on the role alone made that token useless. Found by review,
    /// and this test is what would have caught it.
    #[tokio::test]
    async fn setup_still_works_when_the_administrator_cannot_log_in() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let store = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // The role, and nothing that proves it. This is the demoted-administrator
        // state that `setup::ensure` writes a token for.
        let alice = store
            .create_account(
                "alice",
                Role::Admin,
                None,
                None,
                &state::Actor::nobody("test"),
                UnixSeconds::new(1000),
            )
            .unwrap();
        assert!(!alice.can_log_in());

        let (status, body) = call(&router, redeem_as(&token, "bob")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let bob = store.account_named("bob").unwrap().expect("bob");
        assert_eq!(bob.role, Role::Admin);
        assert!(bob.can_log_in());
    }

    /// `GET /api/setup` on every door, through the real router: a usable token, a missing one,
    /// and an administrator. It needs no credential, a wrong one changes nothing and counts no
    /// failure, and the answer is not kept by a cache.
    #[tokio::test]
    async fn the_setup_state_is_open_on_every_door() {
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let (dir, state, _manager, token) = crate::testing::fresh();
            let attempts = std::sync::Arc::clone(&state.attempts);
            let router = crate::testing::router(state, door);
            let read = |credential: Option<(&str, String)>| {
                let mut request = Request::builder().uri("/api/setup");
                if let Some((name, value)) = credential {
                    request = request.header(name, value);
                }
                request.body(Body::empty()).unwrap()
            };
            let answer = |request: Request<Body>| {
                let router = router.clone();
                async move {
                    let answer = router.oneshot(request).await.unwrap();
                    let cache = answer.headers().get(header::CACHE_CONTROL).cloned();
                    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20);
                    let body = String::from_utf8(bytes.await.unwrap().to_vec()).unwrap();
                    (body, cache)
                }
            };
            let usable = String::from(r#"{"needed":true,"token_usable":true}"#);
            let no_store = Some(axum::http::HeaderValue::from_static("no-store"));
            assert_eq!(answer(read(None)).await, (usable.clone(), no_store.clone()));
            let bearer = format!("Bearer {}", crate::testing::TOKEN);
            let wrong = [
                ("authorization", bearer),
                ("cookie", String::from("tadoru_session=gone.not-a-secret")),
            ];
            for credential in wrong {
                let (body, _) = answer(read(Some(credential.clone()))).await;
                assert_eq!(body, usable, "{door:?} {credential:?}");
            }
            assert_eq!(attempts.count("id testtoken"), (0, 0), "{door:?}");
            assert_eq!(attempts.count("cred 192.0.2.9"), (0, 0), "{door:?}");

            // A missing token is not usable, and the answer names no path.
            let file = crate::setup::path(&dir.path().join("state"));
            let kept = std::fs::read(&file).unwrap();
            std::fs::remove_file(&file).unwrap();
            let (body, _) = answer(read(None)).await;
            assert_eq!(body, r#"{"needed":true,"token_usable":false}"#, "{door:?}");
            // Back as the store writes it, at mode 0600, so the token is usable again.
            let mut restore = std::fs::OpenOptions::new();
            restore.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut restore, crate::setup::FILE_MODE);
            std::io::Write::write_all(&mut restore.open(&file).unwrap(), &kept).unwrap();
            let (body, _) = answer(read(None)).await;
            assert_eq!(body, usable, "{door:?}");

            let (status, body) = call(&router, redeem_as(&token, "alice")).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {body}");
            let (body, cache) = answer(read(None)).await;
            assert_eq!((body.as_str(), cache), (r#"{"needed":false}"#, no_store));
        }
    }

    /// `token_usable` is the question of the next start, not of a redemption. A token whose file
    /// somebody widened is one the next start replaces, and until then it still redeems.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_widened_token_is_not_usable_and_still_redeems() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, state, _manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let root = dir.path().join("state");
        let router = crate::testing::router(state, crate::Door::Socket);
        let widened = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(crate::setup::path(&root), widened).unwrap();
        let answer = crate::setup::status(&root, &auth, UnixSeconds::new(now_seconds())).unwrap();
        assert_eq!(
            serde_json::to_value(answer).unwrap(),
            serde_json::json!({"needed": true, "token_usable": false})
        );
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Wrong setup tokens whose identifier reads like the key of a login count under a key of
    /// their own, so they cannot lock alice out of the logins from her uid. Found by review.
    #[tokio::test]
    async fn a_setup_token_cannot_spend_the_logins_of_a_uid() {
        let (_dir, state, _manager, _token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        for _ in 0..10 {
            let forged = tadoru_core::Secret::new(String::from("uid:1000 alice.not-the-secret"));
            let (status, body) = call(&router, redeem_as(&forged, "alice")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
        let mut login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "alice", "password": "a wrong passphrase"}).to_string(),
            ))
            .unwrap();
        login.extensions_mut().insert(crate::Peer { uid: 1000 });
        let (status, body) = call(&router, login).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// Every protected row of `ROUTES` answers 401 through the real router with no credential,
    /// and no open row does. A change answers it with its body unread, which only the guard does.
    #[tokio::test]
    async fn every_protected_row_answers_401_with_no_credential() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        for route in crate::guard::ROUTES {
            let path: String = route
                .path
                .split('/')
                .map(|part| if part.starts_with('{') { "x" } else { part })
                .collect::<Vec<_>>()
                .join("/");
            // A change carries a body that says whether anybody read it. Its handler would read it
            // before its own check, so only the guard can answer it unread. A read has no body, so
            // for a read this holds the weaker rule: no route serves without a credential.
            let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let request = Request::builder()
                .method(route.method.clone())
                .uri(path.as_str())
                .header("content-type", "application/json")
                .header("content-length", 16)
                .body(Body::new(Watched {
                    read: std::sync::Arc::clone(&read),
                    left: if route.body > 0 { 16 } else { 0 },
                }))
                .unwrap();
            let (status, body) = call(&router, request).await;
            if route.needs == crate::guard::Needs::Open {
                assert_ne!(status, StatusCode::UNAUTHORIZED, "{} {path}", route.method);
            } else {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{} {path}: {body}",
                    route.method
                );
                assert!(
                    !read.load(std::sync::atomic::Ordering::SeqCst),
                    "{} {path} read its body before the guard",
                    route.method
                );
            }
        }
    }

    /// A body that says whether anybody read it.
    struct Watched {
        read: std::sync::Arc<std::sync::atomic::AtomicBool>,
        left: usize,
    }

    impl hyper::body::Body for Watched {
        type Data = hyper::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            this.read.store(true, std::sync::atomic::Ordering::SeqCst);
            let left = std::mem::take(&mut this.left);
            std::task::Poll::Ready(
                (left > 0).then(|| Ok(hyper::body::Frame::data(vec![b' '; left].into()))),
            )
        }
    }

    /// 8 MiB to a write route with no credential is 401, and with the token of a viewer 403. The
    /// server reads the head alone for both. An operator's small body is read, which proves the
    /// probe.
    #[tokio::test]
    async fn the_role_comes_before_the_body() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let size = crate::MAX_BODY;
        let send = |token: Option<String>| {
            let router = router.clone();
            async move {
                let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let mut request = Request::builder()
                    .method("PATCH")
                    .uri("/api/server")
                    .header("content-type", "application/json")
                    .header("content-length", size);
                if let Some(token) = token {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
                let body = Body::new(Watched {
                    read: std::sync::Arc::clone(&read),
                    left: size,
                });
                let (status, _) = call(&router, request.body(body).unwrap()).await;
                (status, read.load(std::sync::atomic::Ordering::SeqCst))
            }
        };
        assert_eq!(send(None).await, (StatusCode::UNAUTHORIZED, false));
        assert_eq!(send(Some(viewer)).await, (StatusCode::FORBIDDEN, false));

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .header("content-length", 1024)
            .header("authorization", format!("Bearer {operator}"))
            .body(Body::new(Watched {
                read: std::sync::Arc::clone(&read),
                left: 1024,
            }))
            .unwrap();
        let (status, _) = call(&router, request).await;
        assert!(read.load(std::sync::atomic::Ordering::SeqCst), "{status}");
    }

    /// Every answer of every door carries the headers of an API answer: a read, a refusal, a
    /// path nobody serves, on the socket and on a TCP door.
    #[tokio::test]
    async fn every_answer_carries_the_headers_of_the_api() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api] {
            let router = crate::testing::router(state.clone(), door);
            for (path, signed_in) in [
                ("/api/health", false),
                ("/api/server", true),
                ("/api/server", false),
                ("/api/nothing", false),
            ] {
                let mut request = Request::builder().uri(path);
                if signed_in {
                    request = request
                        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
                }
                let answer = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let headers = answer.headers();
                for (name, value) in [
                    ("cache-control", "no-store"),
                    (
                        "content-security-policy",
                        "default-src 'none'; frame-ancestors 'none'",
                    ),
                    ("x-content-type-options", "nosniff"),
                    ("referrer-policy", "no-referrer"),
                    ("cross-origin-resource-policy", "same-origin"),
                ] {
                    assert_eq!(
                        headers.get(name).and_then(|value| value.to_str().ok()),
                        Some(value),
                        "{door:?} {path} {}: {name}",
                        answer.status()
                    );
                }
            }
        }
    }

    /// The cookie goes only where the session is what proved nobody. A live session beside a
    /// wrong bearer token stays, and so does a session refused with 429. A session cookie that
    /// does not read as one is dead too, and goes. Health on a TCP door counts its failures, so
    /// the eleventh wrong token is 429, and the door of the console reads as the door of the API.
    #[tokio::test]
    async fn health_clears_a_cookie_only_when_the_session_proved_nobody() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let tcp = crate::testing::router(state.clone(), crate::Door::Api);
        let health = |method: &str, headers: &[(&str, &str)]| {
            let mut request = Request::builder().method(method).uri("/api/health");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request.body(Body::empty()).unwrap()
        };
        let cleared = |answer: &axum::response::Response| {
            answer
                .headers()
                .get("set-cookie")
                .and_then(|value| value.to_str().ok())
                == Some("tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
        };
        let kept = |answer: &axum::response::Response| answer.headers().get("set-cookie").is_none();

        // A live session, from a login.
        let login = tcp
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let live = login
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap()
            .to_string();
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[
                    ("cookie", &live),
                    ("authorization", "Bearer gone.not-a-secret"),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(kept(&answer), "a wrong token took the live session with it");

        // An `Authorization` that is not a bearer token is not in front of the cookie.
        let basic = ("authorization", "Basic eDp5");
        let answer = tcp
            .clone()
            .oneshot(health("GET", &[basic, ("cookie", &live)]))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[basic, ("cookie", "tadoru_session=gone.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(cleared(&answer));

        // Another cookie with a byte that is not ASCII neither hides the session nor stands for
        // one.
        let mut beside = health("GET", &[]);
        beside.headers_mut().insert(
            "cookie",
            axum::http::HeaderValue::from_bytes(format!("{live}; x=d\u{e4}rk").as_bytes()).unwrap(),
        );
        let answer = tcp.clone().oneshot(beside).await.unwrap();
        assert_eq!(
            answer.status(),
            StatusCode::OK,
            "the live session was not read"
        );
        let mut alone = health("GET", &[]);
        alone.headers_mut().insert(
            "cookie",
            axum::http::HeaderValue::from_bytes("x=d\u{e4}rk".as_bytes()).unwrap(),
        );
        let (status, body) = call(&tcp, alone).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"live":true}"#)
        );

        for unreadable in [
            "tadoru_session=garbage",
            "tadoru_session=",
            "tadoru_session",
        ] {
            let answer = tcp
                .clone()
                .oneshot(health("GET", &[("cookie", unreadable)]))
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{unreadable}");
            assert!(cleared(&answer), "{unreadable} stayed");
        }

        for _ in 0..10 {
            let answer = tcp
                .clone()
                .oneshot(health(
                    "GET",
                    &[("cookie", "tadoru_session=spent.not-a-secret")],
                ))
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        }
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[("cookie", "tadoru_session=spent.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(kept(&answer), "a 429 proves nothing about the session");

        let head = tcp
            .clone()
            .oneshot(health(
                "HEAD",
                &[("cookie", "tadoru_session=gone.other-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::UNAUTHORIZED);
        assert!(cleared(&head), "a HEAD clears a dead cookie too");
        let (status, body) = call(
            &tcp,
            health("HEAD", &[("authorization", &format!("Bearer {viewer}"))]),
        )
        .await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, ""),
            "a HEAD has no body"
        );
        let console = crate::testing::router(state, crate::Door::Console);
        let (status, body) = call(&console, health("GET", &[])).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"live":true}"#)
        );
    }

    /// A dead session cookie stands in the way of no open route: the schema, a setup and a
    /// login answer as they do without it, and the login sets a new session.
    #[tokio::test]
    async fn a_dead_cookie_stands_in_the_way_of_no_open_route() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Api);
        let dead = "tadoru_session=gone.not-a-secret";
        let with = |request: axum::http::request::Builder, cookie: bool| {
            if cookie {
                request.header("cookie", dead)
            } else {
                request
            }
        };
        let json = |method: &str, uri: &str, body: serde_json::Value, cookie: bool| {
            with(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json"),
                cookie,
            )
            .body(Body::from(body.to_string()))
            .unwrap()
        };
        for cookie in [false, true] {
            let schema = with(Request::builder().uri("/api/openapi.json"), cookie)
                .body(Body::empty())
                .unwrap();
            assert_eq!(call(&router, schema).await.0, StatusCode::OK);
            // A real setup, on a fresh server each time, so a guard that read the dead cookie
            // first would refuse the one that carries it.
            let (_fresh, fresh, _manager, token) = crate::testing::fresh();
            let fresh = crate::testing::router(fresh, crate::Door::Api);
            let setup = json(
                "POST",
                "/api/setup",
                serde_json::json!({"token": token.expose(), "user": "alice", "password": "a long enough passphrase"}),
                cookie,
            );
            let (status, body) = call(&fresh, setup).await;
            assert_eq!(status, StatusCode::OK, "{cookie}: {body}");
        }
        let login = router
            .clone()
            .oneshot(json(
                "POST",
                "/api/session",
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"}),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let session = login
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            session.starts_with("tadoru_session=") && !session.starts_with("tadoru_session=;"),
            "{session:?}"
        );
    }

    /// Over TCP only the role counts: every route that takes the socket's word answers 401 on a
    /// TCP door with no credential, even with the word of the kernel in the request.
    #[tokio::test]
    async fn the_socket_word_counts_for_nothing_over_tcp() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            for route in crate::guard::ROUTES.iter().filter(|route| route.socket) {
                let path: String = route
                    .path
                    .split('/')
                    .map(|part| if part.starts_with('{') { "x" } else { part })
                    .collect::<Vec<_>>()
                    .join("/");
                let mut request = Request::builder()
                    .method(route.method.clone())
                    .uri(path.as_str())
                    .body(Body::empty())
                    .unwrap();
                request.extensions_mut().insert(crate::Local {
                    uid: 998,
                    pid: None,
                });
                let (status, body) = call(&router, request).await;
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{door:?} {} {path}: {body}",
                    route.method
                );
            }
        }
    }

    /// A login over a TCP door sets the cookie with `Secure`, and a logout clears it with the same
    /// flags and `Max-Age=0`. On the socket the cookie carries no `Secure`. The expected headers are
    /// written out, so they do not come from the code that writes them.
    #[tokio::test]
    async fn the_cookie_is_secure_on_a_tcp_door_alone() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        for (door, secure) in [
            (crate::Door::Api, true),
            (crate::Door::Console, true),
            (crate::Door::Socket, false),
        ] {
            let router = crate::testing::router(state.clone(), door);
            let login = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/session")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::OK, "{door:?}");
            let set = login.headers()["set-cookie"].to_str().unwrap().to_string();
            let flags = if secure {
                " Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
            } else {
                " Path=/api; HttpOnly; SameSite=Strict; Max-Age=28800"
            };
            let (value, rest) = set.split_once(';').unwrap();
            assert_eq!(rest, flags, "{door:?}: {set}");
            let (id, secret) = value
                .strip_prefix("tadoru_session=")
                .unwrap()
                .split_once('.')
                .unwrap();
            assert!(
                id.len() == 12
                    && secret.len() == 64
                    && (id.bytes().chain(secret.bytes())).all(|byte| byte.is_ascii_hexdigit()),
                "{set}"
            );
            let csrf = serde_json::from_slice::<serde_json::Value>(
                &axum::body::to_bytes(login.into_body(), 1 << 16)
                    .await
                    .unwrap(),
            )
            .unwrap()["csrf"]
                .as_str()
                .unwrap()
                .to_string();
            let cookie = set.split(';').next().unwrap().to_string();
            let out = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri("/api/session")
                        .header("cookie", &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(out.status(), StatusCode::NO_CONTENT, "{door:?}");
            let cleared = if secure {
                "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            } else {
                "tadoru_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0"
            };
            assert_eq!(out.headers()["set-cookie"], cleared, "{door:?}");
        }
    }

    /// One request to `router`: its status, the headers named, and the body as JSON, or `null`.
    async fn answered(
        router: &Router,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let answer = router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (answer.status(), answer.headers().clone());
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, headers, body)
    }

    /// A reload reads the session back, on every door: the read with the cookie alone answers what
    /// the login answered, its forgery token makes a change, and a logout ends the read. Both
    /// answers that carry the token are kept by no cache, and no answer admits another origin.
    #[tokio::test]
    async fn a_reload_reads_the_session_back() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let evil = ("origin", "https://evil.example");
            let login = Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .header(evil.0, evil.1)
                .body(Body::from(
                    r#"{"user": "tester", "password": "a long enough passphrase"}"#,
                ))
                .unwrap();
            let (status, logged_in, identity) = answered(&router, login).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {identity}");
            let jar = logged_in["set-cookie"].to_str().unwrap();
            let cookie = jar.split(';').next().unwrap().to_string();
            let read = |cookie: &str| {
                Request::builder()
                    .uri("/api/session")
                    .header("cookie", cookie)
                    .header(evil.0, evil.1)
                    .body(Body::empty())
                    .unwrap()
            };
            let (status, headers, back) = answered(&router, read(&cookie)).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {back}");
            assert_eq!(back, identity, "{door:?}");
            let lifetime = back["expires_at"].as_i64().unwrap() - now_seconds();
            assert!((auth::SESSION_LIFETIME - 5..=auth::SESSION_LIFETIME).contains(&lifetime));
            // The answer names the account and its session, and no part of the cookie.
            let session_id = cookie.trim_start_matches("tadoru_session=");
            let session_id = session_id.split('.').next().unwrap();
            assert!(!back.to_string().contains(session_id), "{door:?} {back}");
            let (_, settings, _) = answered(
                &router,
                Request::builder()
                    .uri("/api/server")
                    .header("cookie", &cookie)
                    .header(evil.0, evil.1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            for (what, headers) in [("login", &logged_in), ("read", &headers)] {
                assert_eq!(headers["cache-control"], "no-store", "{door:?} {what}");
                assert_eq!(headers["vary"], "Cookie", "{door:?} {what}");
            }
            for headers in [&logged_in, &headers, &settings] {
                assert!(
                    !headers.contains_key("access-control-allow-origin")
                        && !headers.contains_key("access-control-allow-credentials"),
                    "{door:?} {headers:?}"
                );
            }

            let change = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header("x-csrf-token", back["csrf"].as_str().unwrap())
                .body(Body::from(r#"{"max_retries":6}"#))
                .unwrap();
            let (status, _, body) = answered(&router, change).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {body}");

            let out = Request::builder()
                .method("DELETE")
                .uri("/api/session")
                .header("cookie", &cookie)
                .header("x-csrf-token", back["csrf"].as_str().unwrap())
                .body(Body::empty())
                .unwrap();
            assert_eq!(answered(&router, out).await.0, StatusCode::NO_CONTENT);
            let (status, _, body) = answered(&router, read(&cookie)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
        }
    }

    /// The read of the session refuses everything that is not a live session cookie: no
    /// credential, a cookie the server does not know, a session past its end, and a bearer token,
    /// which gets 400. The socket proves nobody for it, though it does for `GET /api/server`.
    #[tokio::test]
    async fn the_session_read_takes_a_live_session_cookie_alone() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let (presented, ended) = tadoru_core::Presented::generate();
        let now = now_seconds();
        let row = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: tester.id.clone(),
            csrf: String::from("the-forgery-token"),
            created_at: UnixSeconds::new(now - auth::SESSION_LIFETIME),
            expires_at: UnixSeconds::new(now),
        };
        let verifier = tester.verifier.clone().unwrap();
        assert!(state.auth.start_session(&row, &verifier).unwrap());
        let ended = format!("tadoru_session={}", ended.expose());
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let read = |path: &str, credential: Option<(&str, &str)>| {
                let mut request = Request::builder().uri(path);
                if let Some((name, value)) = credential {
                    request = request.header(name, value);
                }
                let mut request = request.body(Body::empty()).unwrap();
                request.extensions_mut().insert(crate::Local {
                    uid: 998,
                    pid: None,
                });
                request
            };
            for (credential, want) in [
                (None, StatusCode::UNAUTHORIZED),
                (
                    Some(("cookie", "tadoru_session=gone.not-a-secret")),
                    StatusCode::UNAUTHORIZED,
                ),
                (Some(("cookie", ended.as_str())), StatusCode::UNAUTHORIZED),
                (
                    Some(("authorization", bearer.as_str())),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, _, body) = answered(&router, read("/api/session", credential)).await;
                assert_eq!(status, want, "{door:?} {credential:?} {body}");
                assert!(body.get("csrf").is_none(), "{door:?} {body}");
            }
            // The control: the same request on the socket reads the settings.
            let (status, _, body) = answered(&router, read("/api/server", None)).await;
            let want = match door {
                crate::Door::Socket => StatusCode::OK,
                crate::Door::Api | crate::Door::Console => StatusCode::UNAUTHORIZED,
            };
            assert_eq!(status, want, "{door:?} {body}");
        }
    }

    /// The answer of `POST /api/setup` starts no session, so it carries no forgery token and no
    /// end.
    #[tokio::test]
    async fn the_setup_answer_has_no_session() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, _, body) = answered(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body.get("csrf").is_none() && body.get("expires_at").is_none(),
            "{body}"
        );
    }

    /// A setup request for one name, with the token as it is.
    pub(super) fn redeem_as(token: &tadoru_core::Secret, user: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": user,
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap()
    }

    /// The `Debug` of the bodies of setup, a login and a new password shows none of their secrets:
    /// the token, the name and the password of a setup, the name and the password of a login, and
    /// both passwords of a change. Break: a derived `Debug`.
    #[test]
    fn the_debug_of_a_body_shows_no_secret() {
        let setup = Setup {
            token: String::from("hunter2-token"),
            user: String::from("hunter2-user"),
            password: String::from("hunter2-password"),
        };
        let login = Login {
            user: String::from("hunter2-user"),
            password: String::from("hunter2-password"),
        };
        let change = NewPassword {
            password: String::from("hunter2-new"),
            current: Some(String::from("hunter2-current")),
        };
        for shown in [
            format!("{setup:?}"),
            format!("{login:?}"),
            format!("{change:?}"),
        ] {
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }

    /// A setup with a wrong token is refused in silence, so its log holds no part of the token, of
    /// the name or of the password that it sent. Two tokens: one that does not read as a token,
    /// `400`, and one with the identifier of the real token and a wrong secret, which goes through
    /// the lookup and the check of the secret, `401`. A failed login after them writes its line
    /// into the same capture, so the capture is live. Break: the body logged.
    #[tokio::test]
    async fn a_setup_with_a_wrong_token_logs_no_secret() {
        for json in [false, true] {
            setup_with_a_wrong_token(json).await;
        }
    }

    /// [`a_setup_with_a_wrong_token_logs_no_secret`] in the text form or the JSON form.
    async fn setup_with_a_wrong_token(json: bool) {
        let (kept, _logging) = crate::testing::capture_as(json);
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let socket = crate::testing::router(state, crate::Door::Socket);
        let (id, _) = token.expose().split_once('.').unwrap();
        for (sent, refused) in [
            (
                String::from("hunter2-token-that-is-wrong"),
                StatusCode::BAD_REQUEST,
            ),
            (format!("{id}.hunter2wrongsecret"), StatusCode::UNAUTHORIZED),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": sent,
                        "user": "hunter2user",
                        "password": "hunter2 a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap();
            let (status, body) = call(&socket, request).await;
            assert_eq!(status, refused, "{sent}: {body}");
        }
        let (status, body) = call(
            &socket,
            log_in_through("198.51.100.1", "nobody", "a long enough guess"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let logged = kept.text();
        assert!(logged.contains("a login failed"), "{json}: {logged}");
        assert!(!logged.contains("hunter2"), "{json}: {logged}");
    }

    /// A store that fails while `POST /api/setup` reads the token answers a 500 with no cause in
    /// it, because a stranger reads it. The cause, the table `tokens` here, is in the log, and
    /// the token and the password are not.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_reading_the_setup_token_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        state::auth::testing::break_table(&dir.path().join("state"), "tokens").unwrap();

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_setup_500(&body, &kept, "the setup token could not be read", "tokens");
        assert_log_holds_no_secret(&kept, &token);
    }

    /// The same for the write of the account: the token reads, and the table `accounts` fails
    /// inside the step that spends it.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_writing_the_credential_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_setup_500(
            &body,
            &kept,
            "the credential of the first administrator could not be written",
            "accounts",
        );
        assert_log_holds_no_secret(&kept, &token);
    }

    /// A store that fails while `POST /api/session` reads the account answers a 500 with no
    /// cause in it, the same for a name with an account and a name without one.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_reading_the_account_of_a_login_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

        let mut answers = Vec::new();
        for user in ["alice", "nobody"] {
            let (status, body) = call(
                &router,
                log_in_through("198.51.100.1", user, "a long enough passphrase"),
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert_fixed_login_500(
                &body,
                &kept,
                "the account of a login could not be read",
                "accounts",
            );
            let errors = kept
                .text()
                .lines()
                .filter(|line| line.contains("ERROR"))
                .count();
            assert_eq!(errors, answers.len() + 1, "one error line per login");
            answers.push(body);
        }
        assert_eq!(answers[0], answers[1], "the name changes the answer");
        assert_log_holds_no_secret(&kept, &token);
    }

    /// The same for the write of the session: the account reads and the password is right, and
    /// the table `sessions` fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_starting_a_session_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        state::auth::testing::break_table(&dir.path().join("state"), "sessions").unwrap();

        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", "alice", "a long enough passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_login_500(
            &body,
            &kept,
            "the session of a login could not be started",
            "sessions",
        );
        assert_log_holds_no_secret(&kept, &token);
    }

    /// A verifier this build cannot read answers as a wrong password does, for a name with that
    /// account and a name without one, counts as a failed attempt, and reaches the log as an error.
    #[tokio::test]
    async fn a_damaged_verifier_answers_as_a_wrong_password() {
        let (kept, _guard) = crate::testing::capture();
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, healthy) = call(
            &router,
            log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{healthy}");
        let alice = state.auth.account_named("alice").unwrap().unwrap();
        let foreign = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CmdRSCdEBsjjJxD+iCs5E";
        state
            .auth
            .set_password(
                &alice.id,
                foreign,
                alice.verifier.as_deref(),
                &state::Actor::nobody("test"),
                UnixSeconds::new(100),
            )
            .unwrap();

        let mut answers = Vec::new();
        for user in ["alice", "nobody"] {
            let (status, body) = call(
                &router,
                log_in_through("198.51.100.1", user, "a long enough passphrase"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            answers.push(body);
        }
        assert_eq!(answers[0], answers[1], "the name changes the answer");
        assert_eq!(answers[0], healthy, "the damage changes the answer");
        let log = kept.text();
        let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
        assert_eq!(errors.len(), 1, "only the damaged account logs one: {log}");
        assert!(
            errors[0].contains("not one this build can read")
                && errors[0].contains("account=alice"),
            "{log}"
        );
        assert!(!log.contains("a long enough passphrase"), "{log}");
        let failed = log.lines().filter(|line| line.contains("a login failed"));
        assert_eq!(failed.count(), 3, "all count as failed attempts: {log}");
    }

    #[cfg(debug_assertions)]
    fn assert_fixed_login_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
        assert!(
            body.contains("the server could not finish the login. The log of the server says why"),
            "{body}"
        );
        for leaked in ["sqlite", table, "no such table", "database"] {
            assert!(!body.contains(leaked), "{leaked} in {body}");
        }
        let log = kept.text();
        assert!(
            log.lines().any(|logged| logged.contains("ERROR")
                && logged.contains(line)
                && logged.contains(table)),
            "the error line names its cause: {log}"
        );
    }

    #[cfg(debug_assertions)]
    fn assert_fixed_setup_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
        assert!(
            body.contains("the server could not finish the setup. The log of the server says why"),
            "{body}"
        );
        for leaked in ["sqlite", table, "no such table", "database"] {
            assert!(!body.contains(leaked), "{leaked} in {body}");
        }
        let log = kept.text();
        assert!(
            log.lines()
                .any(|logged| logged.contains(line) && logged.contains(table)),
            "the line of the error names its cause: {log}"
        );
    }

    #[cfg(debug_assertions)]
    fn assert_log_holds_no_secret(kept: &crate::testing::Kept, token: &tadoru_core::Secret) {
        let log = kept.text();
        assert!(!log.contains(token.expose()), "the token is in the log");
        assert!(
            !log.contains("a long enough passphrase"),
            "the password is in the log"
        );
    }

    /// Each refusal that is a 500 answers the fixed detail with no cause, and a refusal the
    /// caller caused, a name another account has, keeps its 409.
    #[test]
    fn a_refusal_of_setup_that_is_a_500_names_no_cause() {
        for (refusal, title) in [
            (
                Refusal::Store(state::StoreError::Failed {
                    operation: "redeeming a setup token",
                    problem: String::from("disk I/O at /var/lib/tadoru/auth.sqlite"),
                }),
                "The credential could not be written",
            ),
            (
                Refusal::Hashing(String::from("out of memory in argon2")),
                "The password could not be hashed",
            ),
            (
                Refusal::Damaged(String::from("bad verifier $argon2id")),
                "The stored password could not be read",
            ),
        ] {
            let problem = unwritten_setup(refusal);
            assert_eq!(problem.status, 500, "{problem:?}");
            assert_eq!(problem.kind, "/problems/storage");
            assert_eq!(problem.title, title);
            assert_eq!(
                problem.detail,
                "the server could not finish the setup. The log of the server says why"
            );
        }
        let taken = unwritten_setup(Refusal::Store(state::StoreError::Refused {
            problem: String::from("name taken"),
        }));
        assert_eq!(taken.status, 409, "{taken:?}");
        assert_eq!(taken.kind, "/problems/refused");
        assert_eq!(taken.detail, "name taken");
    }

    /// A name this server will not carry is refused before the token is spent, so
    /// a typo does not cost the installation its one token.
    #[tokio::test]
    async fn a_name_that_is_refused_does_not_spend_the_token() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let redeem = |user: &str, password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token.expose(),
                        "user": user,
                        "password": password,
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let (status, body) = call(&router, redeem("Alice", "a long enough passphrase")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("lower case"), "{body}");

        // A password too short to be one is refused for the same reason.
        let (status, body) = call(&router, redeem("alice", "short")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

        // And the token still works.
        let (status, body) = call(&router, redeem("alice", "a long enough passphrase")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A login gives a cookie and a forgery token. The cookie reads, and it changes
    /// something only when the forgery token comes with it.
    #[tokio::test]
    async fn a_cookie_needs_the_forgery_token_to_change_anything() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);

        let setup = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(call(&router, setup).await.0, StatusCode::OK);

        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "alice", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get("set-cookie")
            .expect("a session cookie")
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        let jar = cookie.split(';').next().unwrap().to_string();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"]
            .as_str()
            .expect("a forgery token")
            .to_string();

        // A read needs no forgery token: another site cannot see the answer.
        let read = Request::builder()
            .uri("/api/server")
            .header("cookie", &jar)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, read).await.0, StatusCode::OK);

        // A change without it is refused, because a browser sends a cookie whether
        // or not the page meant to.
        let change = |csrf: Option<&str>| {
            let mut builder = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("cookie", &jar)
                .header("content-type", "application/json");
            if let Some(csrf) = csrf {
                builder = builder.header("x-csrf-token", csrf);
            }
            builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
        };

        let (refused, body) = call(&router, change(None)).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
        // Still the adopted generation. Redeeming the token made an account and not a
        // revision, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(1));

        let (allowed, body) = call(&router, change(Some(&csrf))).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // Logging out ends it, and the cookie stops working at once.
        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", &jar)
            .header("x-csrf-token", &csrf)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, out).await.0, StatusCode::NO_CONTENT);
        let read = Request::builder()
            .uri("/api/server")
            .header("cookie", &jar)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, read).await.0, StatusCode::UNAUTHORIZED);
    }

    /// A bearer token needs no forgery token, because a browser does not send one
    /// by itself. That is the whole reason the two are treated differently.
    #[tokio::test]
    async fn a_bearer_token_needs_no_forgery_token() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A wrong password and a name that does not exist take about the same time,
    /// and neither answer says which half was wrong. A faster answer for one of
    /// them tells somebody probing which names are real.
    #[tokio::test]
    async fn a_wrong_password_costs_what_a_right_one_costs() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let setup = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(call(&router, setup).await.0, StatusCode::OK);

        let attempt = |user: &str, password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"user": user, "password": password}).to_string(),
                ))
                .unwrap()
        };
        let timed = |request| async {
            let at = std::time::Instant::now();
            let (status, body) = call(&router, request).await;
            (status, body, at.elapsed())
        };

        let (wrong, body, with_a_name) = timed(attempt("alice", "not the passphrase")).await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        // It names both halves, which is the same as naming neither.
        assert!(body.contains("name or the password"), "{body}");

        let (unknown, other, without_one) = timed(attempt("nobody", "not the passphrase")).await;
        assert_eq!(unknown, StatusCode::UNAUTHORIZED);
        assert_eq!(body, other, "the two answers differ");

        // A wide tolerance on purpose: this is about one costing nothing, not about
        // the two being equal to the microsecond.
        let ratio = with_a_name.as_secs_f64() / without_one.as_secs_f64().max(f64::EPSILON);
        assert!(
            (0.25..=4.0).contains(&ratio),
            "a name that does not exist answered {ratio} times as fast"
        );
    }

    /// A token nobody issued creates nothing. This is the defect review found: the
    /// identity was written before the token was checked, so anybody who could
    /// reach the socket could name themselves an administrator and be told 401.
    #[tokio::test]
    async fn a_token_nobody_issued_writes_nothing() {
        let (_dir, state, manager, _token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let invented = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": "abcdef.0011223344556677889900112233445566778899001122334455667788990011",
                    "user": "intruder",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        let (status, body) = call(&router, invented).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "an invented token became a revision"
        );
        assert!(
            auth.account_named("intruder").unwrap().is_none(),
            "an invented token made an account"
        );
    }

    /// A spent token cannot make a second administrator, under any name.
    #[tokio::test]
    async fn a_spent_token_cannot_make_a_second_administrator() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let redeem = |user: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token.expose(),
                        "user": user,
                        "password": "a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        assert_eq!(call(&router, redeem("alice")).await.0, StatusCode::OK);

        let (status, body) = call(&router, redeem("mallory")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(
            auth.account_named("mallory").unwrap().is_none(),
            "a spent token made another account"
        );
        assert_eq!(auth.accounts().unwrap().len(), 1);
        // And nothing about it was a configuration change.
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// An operator can roll back, and a viewer cannot.
    ///
    /// A rollback restores configuration files, and every one of those is a file an operator can
    /// change one setting at a time, so it reaches no state an operator could not write. It used to
    /// need the role that changes who exists, because `users.toml` was one of the files it
    /// restored: rolling back was a way to restore an old role or an old password verifier without
    /// the role for either. Accounts left the configuration and that class of escalation went with
    /// them.
    #[tokio::test]
    async fn an_operator_can_roll_back_and_a_viewer_cannot() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "an operator changes a setting: {body}"
        );

        let back = || {
            signed()
                .method("POST")
                .uri("/api/revisions/1/rollback")
                .body(Body::empty())
                .unwrap()
        };
        let (allowed, body) = call(&router, back()).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));

        let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (refused, body) = call(&router, back()).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// The last administrator who can log in cannot be demoted or removed, because
    /// the way back is a setup token rather than a file to edit.
    #[tokio::test]
    async fn the_last_administrator_cannot_be_demoted() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        // By identifier: a request names an account by the thing a rename does not move.
        let demote = |name: &str| {
            let id = auth
                .account_named(name)
                .unwrap()
                .unwrap_or_else(|| panic!("{name} has an account"))
                .id;
            signed()
                .method("PATCH")
                .uri(format!("/api/accounts/{id}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"role":"viewer"}"#))
                .unwrap()
        };

        // The harness makes two administrators who can log in, so one can step down.
        let (status, body) = call(&router, demote("keeper")).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The last one cannot.
        let (status, body) = call(&router, demote("tester")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("last administrator"), "{body}");
        assert_eq!(
            auth.account_named("tester").unwrap().unwrap().role,
            Role::Admin,
            "the role changed anyway"
        );

        // And neither can they be removed.
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!(
                    "/api/accounts/{}",
                    auth.account_named("tester").unwrap().unwrap().id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(auth.account_named("tester").unwrap().is_some());
    }

    /// The API cannot leave a server with nobody who can administer, and it writes a
    /// setup token if something else does.
    ///
    /// The guard is in the store, inside the transaction that would do it, so two
    /// requests cannot each see the other administrator and both act. The check after
    /// a change is the second line: an account change is now the way a server loses
    /// its last administrator, so the way back in is written there rather than at the
    /// next restart. Both found by review.
    #[tokio::test]
    async fn the_api_cannot_leave_nobody_who_can_administer() {
        let (dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let token = crate::setup::path(&dir.path().join("state"));
        assert!(!token.exists(), "a served harness needs no token");

        let demote = |name: &str| {
            let id = auth
                .account_named(name)
                .unwrap()
                .unwrap_or_else(|| panic!("{name} has an account"))
                .id;
            signed()
                .method("PATCH")
                .uri(format!("/api/accounts/{id}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"role":"viewer"}"#))
                .unwrap()
        };

        // One of two steps down.
        let (status, body) = call(&router, demote("keeper")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!token.exists(), "somebody can still administer");

        // The last one cannot, over the API or by removal.
        let (status, body) = call(&router, demote("tester")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!(
                    "/api/accounts/{}",
                    auth.account_named("tester").unwrap().unwrap().id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            auth.account_named("tester").unwrap().unwrap().role,
            Role::Admin
        );

        // And the state root has no token, because nothing was lost.
        assert!(!token.exists());
    }

    /// A session cookie is refused when the secret is wrong, when the session has
    /// ended, and when the forgery token is present and wrong.
    #[tokio::test]
    async fn a_session_is_refused_when_anything_about_it_is_wrong() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let now = now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let verifier = tester.verifier.clone().expect("the tester has a password");
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-right-one"),
                    created_at: UnixSeconds::new(now),
                    expires_at: UnixSeconds::new(now + 60),
                },
                &verifier,
            )
            .unwrap()
        );
        let router = crate::testing::router(state, crate::Door::Socket);

        let with = |cookie: String, csrf: Option<&str>| {
            let mut builder = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("cookie", cookie)
                .header("content-type", "application/json");
            if let Some(csrf) = csrf {
                builder = builder.header("x-csrf-token", csrf);
            }
            builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
        };
        let good = format!("tadoru_session={}", whole.expose());

        // The right cookie and a wrong forgery token.
        let (status, body) = call(&router, with(good.clone(), Some("not-the-right-one"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // The right identifier and a wrong secret.
        let wrong = format!("tadoru_session={}.0011223344", presented.id);
        let (status, body) = call(&router, with(wrong, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        // The right cookie, the right forgery token, and the session is over. The same
        // identifier, so the cookie above is the one presented, which means the first
        // session goes before the ended one starts.
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        assert!(auth.forget_session(&presented.id).unwrap());
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-right-one"),
                    created_at: UnixSeconds::new(now - 120),
                    expires_at: UnixSeconds::new(now - 1),
                },
                &verifier,
            )
            .unwrap()
        );
        let (status, body) = call(&router, with(good, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// Somebody removed from `users.toml` loses their password and their tokens, so
    /// the same name added again later does not come back with the old password
    /// Removing an account takes away what proved it, in one transaction: the
    /// verifier, the tokens and the sessions.
    ///
    /// This used to be a rule that a pass applied after every configuration change,
    /// because the identity was in a file and the credential was in a database. A
    /// failure between the two left a credential that came back to life when the
    /// name was reused. There is nothing to chase now.
    #[tokio::test]
    async fn removing_an_account_takes_away_what_proved_it() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // A second account with a password and a token of their own.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let bob = auth.account_named("bob").unwrap().expect("bob");
        auth.set_password(
            &bob.id,
            "verifier",
            None,
            &state::Actor::nobody("test"),
            UnixSeconds::new(100),
        )
        .unwrap();

        let (presented, whole) = tadoru_core::Presented::generate();
        auth.put_token(
            &state::Token {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                kind: state::TokenKind::Api,
                label: None,
                account: Some(bob.id.clone()),
                created_at: UnixSeconds::new(100),
                expires_at: None,
                spent_at: None,
            },
            None,
            UnixSeconds::new(100),
        )
        .unwrap();
        let as_bob = || {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {}", whole.expose()))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::OK);

        // Now bob goes.
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!("/api/accounts/{}", bob.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
        assert!(auth.account_named("bob").unwrap().is_none());
        assert!(
            auth.token(&presented.id).unwrap().is_none(),
            "the token outlived the account"
        );

        // A name that comes back is a different account, so nothing of bob's works
        // for it. That is what the identifier is for.
        let (status, _) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let again = auth.account_named("bob").unwrap().expect("bob again");
        assert_ne!(again.id, bob.id);
        assert!(!again.can_log_in(), "the old password came back");
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
    }

    /// A path nobody serves and a method a path does not take answer with a problem
    /// document, the same as every other failure. A client that has one way of reading a
    /// failure had two before this. Found by review.
    #[tokio::test]
    async fn an_unknown_path_and_a_wrong_method_are_problem_documents() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/nothing-here")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("/problems/not-found"), "{body}");

        let wrong = signed()
            .method("DELETE")
            .uri("/api/server")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, wrong).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert!(body.contains("/problems/method-not-allowed"), "{body}");
    }

    /// A name another account has is the caller's mistake, so it is a conflict.
    #[tokio::test]
    async fn a_name_another_account_has_is_a_conflict_and_not_a_failure() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Socket);

        let add = || {
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap()
        };
        assert_eq!(call(&router, add()).await.0, StatusCode::CREATED);

        // 409 and not 500. A name collision reported as a server failure sends an
        // operator looking for a broken database. Found by review.
        let (status, body) = call(&router, add()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("that name"), "{body}");
    }

    /// An account an administrator added can be given a password and then log in.
    /// Changing your own needs the one being replaced.
    #[tokio::test]
    async fn a_password_makes_an_account_usable() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let accounts = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let add = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap();
        assert_eq!(call(&router, add).await.0, StatusCode::CREATED);

        // An administrator sets it, without knowing a current password there is not.
        let set = |user: &str, body: serde_json::Value| {
            let who = accounts
                .account_named(user)
                .unwrap()
                .map_or_else(|| String::from("no-such-account"), |account| account.id);
            signed()
                .method("PUT")
                .uri(format!("/api/accounts/{who}/password"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let (status, body) = call(
            &router,
            set(
                "bob",
                serde_json::json!({"password": "bob's long passphrase"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        // And bob can log in with it.
        let login = |password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"user": "bob", "password": password}).to_string(),
                ))
                .unwrap()
        };
        assert_eq!(
            call(&router, login("bob's long passphrase")).await.0,
            StatusCode::OK
        );

        // Nobody without an account gets one.
        let (status, body) = call(
            &router,
            set(
                "nobody",
                serde_json::json!({"password": "a long enough passphrase"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        // And a password too short to be one is refused.
        let (status, body) = call(
            &router,
            set("bob", serde_json::json!({"password": "short"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    /// Changing your own password needs the one being replaced, so a borrowed
    /// session cannot lock its owner out of their own account.
    #[tokio::test]
    async fn changing_your_own_password_needs_the_current_one() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        auth.set_password(
            &tester.id,
            &tadoru_core::hash_password(&tadoru_core::Secret::new("the first passphrase")).unwrap(),
            None,
            &state::Actor::nobody("test"),
            UnixSeconds::new(100),
        )
        .unwrap();
        let router = crate::testing::router(state, crate::Door::Socket);

        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let change = |body: serde_json::Value| {
            signed()
                .method("PUT")
                .uri(format!("/api/accounts/{}/password", tester.id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        let (status, body) = call(
            &router,
            change(serde_json::json!({"password": "the second passphrase"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = call(
            &router,
            change(serde_json::json!({
                "password": "the second passphrase",
                "current": "not the first passphrase",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = call(
            &router,
            change(serde_json::json!({
                "password": "the second passphrase",
                "current": "the first passphrase",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }

    /// A viewer logs out and manages their own tokens. Neither is a configuration
    /// change, and a viewer who could not log out would be one who cannot stop
    /// being logged in.
    #[tokio::test]
    async fn a_viewer_can_log_out_and_keep_their_own_tokens() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let auth = std::sync::Arc::clone(&state.auth);

        // A session for the viewer, which is what logging out ends.
        let now = now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let verifier = tester.verifier.clone().expect("the tester has a password");
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: UnixSeconds::new(now),
                    expires_at: UnixSeconds::new(now + 600),
                },
                &verifier,
            )
            .unwrap()
        );
        let router = crate::testing::router(state, crate::Door::Socket);

        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", format!("tadoru_session={}", whole.expose()))
            .header("x-csrf-token", "the-forgery-token")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, out).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "a viewer cannot log out: {body}"
        );
        assert!(auth.session(&presented.id).unwrap().is_none());

        let make = signed()
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"label":"a dashboard"}"#))
            .unwrap();
        let (status, body) = call(&router, make).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = created["id"].as_str().unwrap().to_string();

        let revoke = signed()
            .method("DELETE")
            .uri(format!("/api/tokens/{id}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, revoke).await.0, StatusCode::NO_CONTENT);
    }

    /// The query log answers a range, filters by client, and pages. Every role
    /// reads it, which is what `viewer` is for.
    #[tokio::test]
    async fn the_query_log_answers_a_range() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/queries")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        // Newest first, which is the order somebody reading a log wants.
        assert_eq!(rows[0]["at"], 2000);
        assert_eq!(rows[0]["name"], "two.example.");
        assert_eq!(rows[0]["source"], "forwarded");
        assert_eq!(rows[0]["kind"], "query");
        assert_eq!(answered["dropped_in_range"], 0);

        // The blocking columns of the blocked row, which the older of the two is. The origin
        // is the word the column holds rather than the number the enum is, and a row nothing
        // blocked leaves it out rather than carrying a word.
        assert_eq!(rows[1]["source"], "blocked");
        assert_eq!(rows[1]["block_origin"], "group");
        assert_eq!(rows[1]["block_group"], "kids");
        // The group of the client is on every row, the unblocked one too.
        assert_eq!(rows[0]["client_group"], "kids", "{body}");
        assert_eq!(rows[1]["client_group"], "kids", "{body}");
        assert!(rows[0]["block_origin"].is_null(), "{body}");

        // The two columns of a cloaked block. `chain` answers as a list of names rather than the
        // JSON text the column holds, so a caller reads it without a second parse. Found by
        // review, which had this route answering a column nothing asserted.
        assert_eq!(rows[1]["block_name"], "tracker.adtech.test.", "{body}");
        assert_eq!(
            rows[1]["chain"],
            serde_json::json!(["one.example.", "tracker.adtech.test."]),
            "{body}"
        );
        assert!(rows[0]["chain"].is_null(), "{body}");

        // The codes answer as a list of numbers, and a row with none as an empty list. An absent
        // field is a row nobody recorded codes for, which is a different thing.
        assert_eq!(
            rows[1]["extended_errors"],
            serde_json::json!([15]),
            "{body}"
        );
        assert_eq!(rows[0]["extended_errors"], serde_json::json!([]), "{body}");

        // The path answers as an object rather than the JSON text that the column holds, and a
        // step of the forwarding mode has no zone. The blocked row holds a text that does not
        // read, and answers no path rather than an error.
        assert_eq!(
            rows[0]["path"],
            serde_json::json!({
                "steps": [
                    {"server": "192.0.2.53:53", "protocol": "udp", "name": "two.example.",
                     "qtype": 1, "answer": "timeout", "queries": 1, "elapsed_us": 2000000,
                     "for": "answer"},
                    {"server": "192.0.2.54:853", "protocol": "tls", "zone": "example.",
                     "name": "two.example.", "qtype": 1, "answer": "answer", "queries": 2,
                     "elapsed_us": 9000, "for": "chain"}
                ],
                "left_out": 1
            }),
            "{body}"
        );
        assert!(rows[1].get("path").is_none(), "{body}");

        // The transport as its word and the AA bit, and neither on a row of an older build.
        assert_eq!(rows[0]["transport"], "https", "{body}");
        assert_eq!(rows[0]["authoritative"], false, "{body}");
        assert!(rows[1].get("transport").is_none(), "{body}");
        assert!(rows[1].get("authoritative").is_none(), "{body}");

        // A range that holds one of them.
        let (_, body) = call(&router, get("/api/queries?from=1500&to=2500")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");

        // A client that asked nothing.
        let (_, body) = call(&router, get("/api/queries?client=198.51.100.9")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(answered["rows"].as_array().unwrap().is_empty(), "{body}");

        // And a limit.
        let (_, body) = call(&router, get("/api/queries?limit=1")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");
    }

    /// A range that holds nothing, and a client that is not an address, are
    /// refused rather than answered with an empty list.
    #[tokio::test]
    async fn a_range_that_cannot_be_read_is_refused() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/queries?from=2000&to=1000")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let (status, body) = call(&router, get("/api/queries?client=not-an-address")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    /// The answer of one read of the query log, as JSON.
    async fn page_of(router: &Router, path: &str) -> serde_json::Value {
        let (status, body) = call(router, get(path)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        serde_json::from_str(&body).unwrap()
    }

    /// The names of the rows of one answer, in its order.
    fn names_of(page: &serde_json::Value) -> Vec<String> {
        page["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| row["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// Each parameter of the cursor, on the two rows of the test server: ids 1 and 2, at 1000
    /// and 2000. Break: a route that drops the ceiling of
    /// `before`, or reads `limit` past the reader's bound, fails here.
    #[tokio::test]
    async fn the_query_log_answers_each_cursor_parameter() {
        let (_dir, router, _) = served();

        let first = page_of(&router, "/api/queries?limit=1").await;
        assert_eq!(first["rows"][0]["id"], 2, "{first}");
        assert_eq!(first["before"], "v1.2000.2.2", "{first}");
        assert_eq!(first["after"], "v1.2", "{first}");
        assert_eq!(first["caught_up"], true, "{first}");
        assert_eq!(first["limit"], 1, "{first}");
        assert_eq!(first["unreadable"], 0, "{first}");

        // The next older page is the last, so it has no `before`.
        let older = page_of(&router, "/api/queries?limit=1&before=v1.2000.2.2").await;
        assert_eq!(names_of(&older), ["one.example."], "{older}");
        assert_eq!(older["rows"][0]["id"], 1, "{older}");
        assert!(older.get("before").is_none(), "{older}");
        // A full last page leaves `before` out too: the reader takes one row past `limit`.
        let whole = page_of(&router, "/api/queries?limit=2").await;
        assert_eq!(names_of(&whole), ["two.example.", "one.example."]);
        assert!(whole.get("before").is_none(), "{whole}");

        // Nothing is newer than the first read, and from the start both rows are.
        let newer = page_of(&router, "/api/queries?after=v1.2").await;
        assert!(names_of(&newer).is_empty(), "{newer}");
        assert!(newer.get("before").is_none(), "{newer}");
        assert_eq!(newer["after"], "v1.2");
        assert_eq!(newer["caught_up"], true);
        let all = page_of(&router, "/api/queries?after=v1.0&limit=1").await;
        assert_eq!(names_of(&all), ["one.example."], "{all}");
        assert_eq!(all["after"], "v1.1");
        assert_eq!(all["caught_up"], false);

        // A cursor past every id of this log is from another log, so the read starts again.
        let other = page_of(&router, "/api/queries?before=v1.9000.77.77").await;
        assert_eq!(names_of(&other), ["two.example.", "one.example."]);
        let other = page_of(&router, "/api/queries?after=v1.77").await;
        // The rows of a newer read are newest first by `at` too.
        assert_eq!(names_of(&other), ["two.example.", "one.example."]);

        // `limit` reads as 1 to 1000, as the reader reads it, and the answer says which.
        for (asked, used) in [("", 1000), ("&limit=0", 1), ("&limit=5000", 1000)] {
            let page = page_of(&router, &format!("/api/queries?from=0{asked}")).await;
            assert_eq!(page["limit"], used, "{asked}: {page}");
        }
    }

    /// Both cursors in one request, and a cursor that is not one, are 400s that say which.
    #[tokio::test]
    async fn a_cursor_that_cannot_be_read_is_refused() {
        let (_dir, router, _) = served();
        for (path, kind, says) in [
            (
                "/api/queries?before=v1.2000.2.2&after=v1.2",
                "/problems/bad-request",
                "before or after, not both",
            ),
            (
                "/api/queries?before=v1.2",
                "/problems/bad-cursor",
                "before: ",
            ),
            (
                "/api/queries?before=2000",
                "/problems/bad-cursor",
                "before: ",
            ),
            (
                "/api/queries?after=v1.2000.2.2",
                "/problems/bad-cursor",
                "after: ",
            ),
            ("/api/queries?after=v1.x", "/problems/bad-cursor", "after: "),
            ("/api/queries?after=", "/problems/bad-cursor", "after: "),
        ] {
            let (status, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(problem["type"], kind, "{path}: {body}");
            assert!(
                problem["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(says),
                "{path}: {body}"
            );
        }
    }

    /// A walk to older rows and a poll of newer ones, through the route, while the writer adds
    /// rows: each row comes once, and a late row with an old `at` comes from the poll. Break: a
    /// `before` whose ceiling reads larger than it was starts the walk again.
    #[tokio::test]
    async fn a_walk_older_and_a_poll_newer_give_each_row_once() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a query log");
        let record = |at: i64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        for (at, name) in [
            (3000, "c.example."),
            (1500, "b.example."),
            (2500, "d.example."),
        ] {
            record(at, name);
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 5).await;

        let mut seen = Vec::new();
        let first = page_of(&router, "/api/queries?limit=2").await;
        seen.extend(names_of(&first));
        let after = first["after"].as_str().expect("after").to_string();

        // Written after the first read: one older than every row, one newer.
        record(500, "late.example.");
        record(4000, "new.example.");
        wait_for_rows(&router, 7).await;

        // A bound on the pages, so a walk that never ends fails rather than hangs.
        // A `before` read answers the `after` of the first page of its walk, though rows came
        // since, and says that more wait past it. The poll keeps its own `after`.
        let second = page_of(
            &router,
            &format!(
                "/api/queries?limit=2&before={}",
                first["before"].as_str().expect("before")
            ),
        )
        .await;
        assert_eq!(second["after"], first["after"], "{second}");
        assert_eq!(second["caught_up"], false, "{second}");

        let mut before = first["before"].as_str().map(String::from);
        let mut pages = 0;
        while let Some(cursor) = before {
            pages += 1;
            assert!(pages <= 10, "the walk does not end: {seen:?}");
            let page = page_of(&router, &format!("/api/queries?limit=2&before={cursor}")).await;
            seen.extend(names_of(&page));
            before = page["before"].as_str().map(String::from);
        }
        assert_eq!(
            seen,
            [
                "c.example.",
                "d.example.",
                "two.example.",
                "b.example.",
                "one.example."
            ]
        );

        let mut after = after;
        let mut polled = Vec::new();
        for _ in 0..10 {
            let page = page_of(&router, &format!("/api/queries?limit=1&after={after}")).await;
            polled.extend(names_of(&page));
            after = page["after"].as_str().expect("after").to_string();
            if page["caught_up"] == true {
                break;
            }
        }
        assert_eq!(polled, ["late.example.", "new.example."]);
        drop(writer);
    }

    /// The sort through the route: a walk of `before` cursors slowest first gives each row once
    /// in that order, ties newest first, and fastest first the other way round. The same `after`
    /// gives the same rows under two orders, each in its own. A cursor of another order is
    /// refused. Break: a route that reads `filtered` and drops the order, or a `before` that loses
    /// its words.
    #[tokio::test]
    async fn the_sort_walks_each_row_once_in_its_order() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
        let log = state.query_log.clone().expect("a query log");
        let record = |at: i64, elapsed_us: u64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                elapsed: std::time::Duration::from_micros(elapsed_us),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        // The two rows of the test server took 0 µs, at 1000 and 2000.
        for (at, elapsed_us, name) in [(3000, 50, "c."), (1500, 900, "b."), (2500, 50, "d.")] {
            record(at, elapsed_us, name);
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 5).await;

        let walk = |order: &'static str| {
            let router = router.clone();
            async move {
                let base = format!("/api/queries?limit=2&sort=duration&order={order}");
                let mut page = page_of(&router, &base).await;
                assert_eq!(page["sort"], "duration", "{page}");
                assert_eq!(page["order"], order, "{page}");
                let mut seen = names_of(&page);
                for _ in 0..10 {
                    let Some(before) = page["before"].as_str().map(String::from) else {
                        return (seen, page["after"].as_str().expect("after").to_string());
                    };
                    assert!(
                        before.starts_with(&format!("v2.duration.{order}.")),
                        "{before}"
                    );
                    page = page_of(&router, &format!("{base}&before={before}")).await;
                    seen.extend(names_of(&page));
                }
                panic!("the walk does not end: {seen:?}");
            }
        };
        let (slowest, after) = walk("desc").await;
        assert_eq!(slowest, ["b.", "c.", "d.", "two.example.", "one.example."]);
        let (fastest, _) = walk("asc").await;
        assert_eq!(fastest, ["one.example.", "two.example.", "d.", "c.", "b."]);

        // Rows written since come with `after` under any order, each in its own.
        record(500, 10, "late.");
        record(4000, 70, "new.");
        wait_for_rows(&router, 7).await;
        let newer = page_of(
            &router,
            &format!("/api/queries?sort=duration&after={after}"),
        )
        .await;
        assert_eq!(names_of(&newer), ["new.", "late."], "{newer}");
        let newer = page_of(&router, &format!("/api/queries?order=asc&after={after}")).await;
        assert_eq!(names_of(&newer), ["late.", "new."], "{newer}");
        assert_eq!(newer["sort"], "time", "{newer}");
        assert_eq!(newer["order"], "asc", "{newer}");

        // Newest first, the answer names the order of before the sort, and its cursor is `v1`.
        let first = page_of(&router, "/api/queries?limit=1").await;
        assert_eq!(
            (&first["sort"], &first["order"]),
            (&"time".into(), &"desc".into())
        );
        let v1 = first["before"].as_str().expect("before").to_string();
        assert!(v1.starts_with("v1."), "{v1}");
        let sorted = page_of(&router, "/api/queries?limit=1&sort=duration").await;
        let v2 = sorted["before"].as_str().expect("before").to_string();
        for (path, says) in [
            (
                format!("/api/queries?sort=duration&before={v1}"),
                "of another sort",
            ),
            (format!("/api/queries?before={v2}"), "of another sort"),
            (
                format!("/api/queries?sort=duration&order=asc&before={v2}"),
                "of another sort",
            ),
            (String::from("/api/queries?sort=took"), "sort: \"took\""),
            (String::from("/api/queries?order=up"), "order: \"up\""),
        ] {
            let (status, body) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            let detail = problem["detail"].as_str().unwrap_or_default();
            assert!(detail.contains(says), "{path}: {body}");
        }
        // The same `v2` reads with its own words: after `b.`, the slowest, comes `new.`.
        let next = page_of(
            &router,
            &format!("/api/queries?limit=1&sort=duration&before={v2}"),
        )
        .await;
        assert_eq!(names_of(&next), ["new."], "{next}");

        // No credential reads no order.
        let bare = Request::builder()
            .uri("/api/queries?sort=duration")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
        drop(writer);
    }

    /// With `to` left out, a row of the current second comes in the first read and a later one in
    /// the poll. A default `to` of the start of this second, or of now, left both out, and the
    /// poll moved past them for good. Break: `to` of `now_seconds() * 1000` again.
    #[tokio::test]
    async fn rows_of_the_current_second_come_with_no_to() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a query log");
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let record = |at: i64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        // Now, and two seconds on: a clock of the read that is a second behind still misses one.
        record(now, "now.example.");
        record(now + 2_000, "soon.example.");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 4).await;

        let first = page_of(&router, "/api/queries").await;
        assert_eq!(
            names_of(&first),
            [
                "soon.example.",
                "now.example.",
                "two.example.",
                "one.example."
            ],
            "{first}"
        );
        record(now + 2_001, "later.example.");
        wait_for_rows(&router, 5).await;
        let after = first["after"].as_str().expect("after");
        let poll = page_of(&router, &format!("/api/queries?after={after}")).await;
        assert_eq!(names_of(&poll), ["later.example."], "{poll}");
        assert_eq!(poll["caught_up"], true, "{poll}");
        drop(writer);
    }

    /// `transport` of a row is one of the words of `QueryTransport`, and the word of each transport
    /// is the label that the rows hold. `From` has no catch-all, so every transport has a word.
    /// Break: rename a word of the schema, and it differs from the label.
    #[test]
    fn the_words_of_a_transport_are_the_labels_the_rows_hold() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let field = &document["components"]["schemas"]["Query"]["properties"]["transport"];
        assert!(
            field
                .to_string()
                .contains("#/components/schemas/QueryTransport"),
            "{field}"
        );
        let transports = [
            tadoru_core::Transport::Udp,
            tadoru_core::Transport::Tcp,
            tadoru_core::Transport::Tls,
            tadoru_core::Transport::Https,
            tadoru_core::Transport::Quic,
            tadoru_core::Transport::Http3,
        ];
        let labels: Vec<&str> = transports.map(tadoru_core::Transport::label).to_vec();
        // The three enums of a transport of the answers: of a row of the query log, of an attempt
        // of the DNS client, and of an entry of the catalog of forwarders. Each writes `h3` for
        // HTTP/3, the word of the rows and the metrics, and not `http3`, which
        // `rename_all` makes of the variant. Break: leave out the `rename` of one.
        for schema in ["QueryTransport", "DnsClientTransport", "ForwarderTransport"] {
            let words = &document["components"]["schemas"][schema]["enum"];
            assert_eq!(*words, serde_json::json!(labels), "{schema}");
        }
        for transport in transports {
            let label = transport.label();
            assert_eq!(
                serde_json::to_value(QueryTransport::from(transport)).unwrap(),
                label
            );
            assert_eq!(
                serde_json::to_value(crate::dns_client::DnsClientTransport::from(transport))
                    .unwrap(),
                label
            );
            assert_eq!(
                serde_json::to_value(crate::forwarder_catalog::ForwarderTransport::from(
                    transport
                ))
                .unwrap(),
                label
            );
        }
    }

    /// The parameters of the query log are optional query parameters in the OpenAPI
    /// document. A handler that takes a `Result` of its query lost the `in` of them once, and the
    /// document then listed them as required path parameters. Found by review.
    #[test]
    fn the_parameters_of_the_query_log_are_optional_query_parameters() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        let names: Vec<&str> = parameters
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .collect();
        assert_eq!(
            names,
            [
                "from",
                "to",
                "client",
                "name",
                "subtree",
                "name_contains",
                "qtype",
                "rcode",
                "failure",
                "source",
                "policy",
                "group",
                "client_name",
                "limit",
                "sort",
                "order",
                "before",
                "after"
            ]
        );
        // `sort` and `order` are closed words, in the parameters and in the answer.
        for (name, schema) in [("sort", "QuerySort"), ("order", "QueryOrder")] {
            let reference = format!("#/components/schemas/{schema}");
            let parameter = parameters
                .iter()
                .find(|parameter| parameter["name"] == name);
            assert_eq!(parameter.unwrap()["schema"]["$ref"], reference.as_str());
            let field = &document["components"]["schemas"]["Queries"]["properties"][name];
            assert_eq!(field["$ref"], reference.as_str(), "{field}");
        }
        for parameter in &parameters {
            assert_eq!(parameter["in"], "query", "{parameter}");
            assert_ne!(parameter["required"], true, "{parameter}");
        }
    }

    /// Each filter of the query log on the two rows of the test server: a blocked query for
    /// `one.example.` at 1000 and a forwarded one for `two.example.` at 2000, both type A, NOERROR,
    /// `applied`, from `kids-tablet` of the group `kids`. The matching of each column is the test
    /// of `state`; this one holds the wiring.
    #[tokio::test]
    async fn the_query_log_reads_each_filter() {
        let (_dir, router, _) = served();
        for (query, want) in [
            ("name=TWO.Example", &["two.example."][..]),
            (
                "name=example&subtree=true",
                &["two.example.", "one.example."],
            ),
            ("name=example", &[]),
            ("name_contains=EXAMPLE", &["two.example.", "one.example."]),
            ("name_contains=two", &["two.example."]),
            ("name_contains=e.ex", &["one.example."]),
            ("name_contains=ample.", &["two.example.", "one.example."]),
            ("name_contains=zzz", &[]),
            (
                "name=example&subtree=true&name_contains=on",
                &["one.example."],
            ),
            ("qtype=A,AAAA", &["two.example.", "one.example."]),
            ("qtype=28", &[]),
            ("rcode=NOERROR", &["two.example.", "one.example."]),
            ("rcode=SERVFAIL,REFUSED", &[]),
            ("failure=true", &[]),
            ("failure=false", &["two.example.", "one.example."]),
            ("source=blocked", &["one.example."]),
            ("source=cache,forwarded", &["two.example."]),
            ("policy=applied", &["two.example.", "one.example."]),
            ("policy=bypassed,group-off", &[]),
            ("group=kids", &["two.example.", "one.example."]),
            ("group=adults", &[]),
            (
                "client_name=kids-tablet&source=forwarded",
                &["two.example."],
            ),
            ("client_name=laptop", &[]),
            ("client=192.0.2.7&name=one.example.", &["one.example."]),
        ] {
            let page = page_of(&router, &format!("/api/queries?{query}")).await;
            assert_eq!(names_of(&page), want, "{query}");
        }

        // A value that does not read is a 400 that names the words of the filter.
        for (query, says) in [
            ("source=cached", "cache, stale, synthesized"),
            ("rcode=SERVFAILED", "by number, from 0 to 4095"),
            ("subtree=true", "subtree goes with name"),
            ("name=.&subtree=true", "the root with subtree=true"),
            ("failure=maybe", "true or false"),
            (
                "qtype=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
                "16 values at most",
            ),
        ] {
            let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            assert!(body.contains(says), "{query}: {body}");
        }

        // The closed words are enums of the document, written with commas.
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        let source = parameters
            .iter()
            .find(|parameter| parameter["name"] == "source")
            .unwrap();
        assert_eq!(source["style"], "form", "{source}");
        assert_eq!(source["explode"], false, "{source}");
        assert_eq!(
            source["schema"]["items"]["$ref"], "#/components/schemas/QuerySource",
            "{source}"
        );
        let subtree = parameters
            .iter()
            .find(|parameter| parameter["name"] == "subtree")
            .unwrap();
        assert_eq!(subtree["schema"]["type"], "boolean", "{subtree}");
        let contains = parameters
            .iter()
            .find(|parameter| parameter["name"] == "name_contains")
            .unwrap();
        assert_eq!(contains["schema"]["type"], "string", "{contains}");
        assert_eq!(contains["schema"]["maxLength"], 255, "{contains}");
        assert_eq!(contains["schema"]["minLength"], 1, "{contains}");
        // The open lists are arrays of text, written with commas too.
        for name in ["qtype", "rcode"] {
            let list = parameters
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap();
            assert_eq!(list["style"], "form", "{list}");
            assert_eq!(list["explode"], false, "{list}");
            assert_eq!(list["schema"]["items"]["type"], "string", "{list}");
        }
    }

    /// A query that does not read, such as `before` sent twice, is a problem document.
    #[tokio::test]
    async fn a_query_that_does_not_read_is_a_problem() {
        let (_dir, router, _) = served();
        for path in [
            "/api/queries?before=v1.2000.2.2&before=v1.1000.1.2",
            "/api/queries?limit=many",
        ] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{path}");
        }
    }

    /// A viewer reads the log, and a stranger does not.
    #[tokio::test]
    async fn the_query_log_needs_credentials_and_any_role() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);

        assert_eq!(call(&router, get("/api/queries")).await.0, StatusCode::OK);

        let bare = Request::builder()
            .uri("/api/queries")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
    }

    /// With no query log, the endpoint says so rather than answering an empty
    /// list. An empty answer and a log that is not running are different things.
    #[tokio::test]
    async fn no_query_log_is_not_an_empty_log() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.queries = None;
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, get("/api/queries")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    /// How long a test of the query log routes waits for a signal. Only a hung test meets it.
    pub(super) const LOG_OUTER: std::time::Duration = std::time::Duration::from_secs(60);

    /// A query log started the way the server starts it, in a state root of its own, put in
    /// place of the one the test server holds. The writer is the caller's to keep.
    pub(super) fn with_started_log(
        state: &mut ApiState,
        state_root: &std::path::Path,
    ) -> query_log::Telemetry {
        let telemetry =
            query_log::TelemetryStore::start(state_root, query_log::Retention::default());
        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
        state.query_log = Some(telemetry.log.clone());
        telemetry
    }

    /// Wait until the log has left `Opening`, and say where it is.
    pub(super) async fn settled(store: &query_log::TelemetryStore) -> query_log::Lifecycle {
        let began = std::time::Instant::now();
        while store.lifecycle() == query_log::Lifecycle::Opening && began.elapsed() < LOG_OUTER {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        store.lifecycle()
    }

    /// A redaction of the names, as the console sends it.
    fn redaction() -> Request<Body> {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap()
    }

    /// The status and the `type` of what each route of the query log answers.
    async fn log_answers(router: &Router) -> Vec<(StatusCode, String)> {
        let mut answers = Vec::new();
        for request in [
            get("/api/queries"),
            redaction(),
            get("/api/stats/hourly"),
            get("/api/stats/top?kind=domains"),
            get("/api/stats/latency"),
        ] {
            let (status, body) = call(router, request).await;
            let kind = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default()["type"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            answers.push((status, kind));
        }
        answers
    }

    /// While the query log opens its database, each of its routes answers 503
    /// `query-log-starting` and does not wait for the open: the gate still holds it when they
    /// answer. Break: a route that answers the error of the
    /// store as `storage`, and 500.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_query_log_routes_answer_starting_while_the_log_opens() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let router = crate::testing::router(state, crate::Door::Socket);

        for (status, kind) in log_answers(&router).await {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(kind, "/problems/query-log-starting");
        }
        assert_eq!(telemetry.store.lifecycle(), query_log::Lifecycle::Opening);
        gate.release();
        drop((telemetry, writer));
    }

    /// The refusals of `name_contains` and where they come among the others: the parse of the
    /// query first, then a log that is not running (503), then the range, then the filters, and
    /// a log that still opens after them (503). Break: check the filters before the store, and
    /// the absent log answers 400.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn name_contains_is_refused_in_its_place() {
        let (_dir, router, _) = served();
        let long = format!("name_contains={}", "a".repeat(256));
        for (query, says) in [
            ("name_contains=", "name_contains takes part of a name"),
            (long.as_str(), "name_contains takes 255 characters at most"),
            ("name_contains=m%C3%BCnchen", "holds letters outside ASCII"),
            (
                "name_contains=a%20b",
                "holds a space or a control character",
            ),
            ("name_contains=a+b", "holds a space or a control character"),
            (
                "name_contains=a&name_contains=b",
                "each parameter of the query log comes once",
            ),
            ("from=2&to=1&name_contains=", "is after 1"),
        ] {
            let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], "/problems/bad-request", "{query}: {body}");
            assert!(
                refused["detail"].as_str().unwrap().contains(says),
                "{query}: {body}"
            );
        }

        // No log running: 503 comes before the filter is read.
        let (_dir, mut state, _, _) = crate::testing::served();
        state.queries = None;
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, get("/api/queries?name_contains=")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/unavailable", "{body}");

        // A log that still opens: the filter is read first, so its 400 comes, and a good
        // filter gets the 503 of the open.
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        for (query, status, kind) in [
            (
                "name_contains=",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            (
                "name_contains=ads",
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/query-log-starting",
            ),
        ] {
            let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(answered, status, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], kind, "{query}: {body}");
        }
        // With both places held, the 429 comes before the 503 of the open, and a filter that
        // does not read still gets its 400.
        let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
            std::sync::Arc::clone(&scanning)
                .try_acquire_owned()
                .unwrap()
        });
        for (query, status, kind) in [
            (
                "name_contains=ads",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
            (
                "name_contains=",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            (
                "qtype=AAAA",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
            (
                "qtype=AAAAA",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            // A read that takes no place does not wait for one: no filter. A `name` alone takes
            // one now, since no index holds the name.
            (
                "",
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/query-log-starting",
            ),
            (
                "name=ads.example",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
        ] {
            let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(answered, status, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], kind, "{query}: {body}");
        }
        drop(held);
        gate.release();
        drop((telemetry, writer));
    }

    /// Which reads of `GET /api/queries` take a place, by the table of `Filter::scans`. With
    /// both places held, each read that scans waits `SCANNING_WAIT` and answers 429 `busy` with
    /// `Retry-After: 1`. Each read that takes no place answers 200 meanwhile: nothing frees a
    /// place, so it took none and waited for none. No index holds a name or a client, so `name`
    /// alone and `client` alone take a place too. Breaks: give `qtype` no place, judge `client`
    /// alone by an index that is gone, judge a
    /// `before` as the first page or an `after` by its filter alone, read `from`
    /// or `to` as no range, or refuse at once, and a row fails.
    #[tokio::test]
    async fn which_reads_take_a_place() {
        let (_dir, state, _, _) = crate::testing::served();
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
            std::sync::Arc::clone(&scanning)
                .try_acquire_owned()
                .unwrap()
        });
        let scans = [
            "name=two.example",
            "client=192.0.2.10",
            "client=192.0.2.10&order=asc",
            "qtype=AAAA",
            "rcode=SERVFAIL",
            "failure=true",
            "source=blocked",
            "policy=bypassed",
            "group=kids",
            "client_name=laptop",
            "name_contains=two",
            "name=example&subtree=true",
            "name=two.example&client=192.0.2.10",
            "client=192.0.2.10&qtype=A",
            "sort=duration",
            "sort=duration&client=192.0.2.10",
            "sort=duration&order=asc&name=two.example",
            "after=v1.0&qtype=AAAA",
            "after=v1.0&name=absent.example",
            "after=v1.0&client=198.51.100.1",
            "after=v1.0&from=1",
            "after=v1.0&to=5",
            "after=v1.1099511627776&rcode=SERVFAIL",
            // A `before` with a ceiling below every row, made by hand, one far above them, and one
            // as a walk makes it. Each takes a place, whatever its filter.
            "before=v1.9223372036854775807.9223372036854775807.0",
            "before=v1.2000.2.9223372036854775807",
            "before=v1.2000.2.2&client=192.0.2.10",
        ];
        let waiting: Vec<_> = scans
            .iter()
            .map(|query| {
                let router = router.clone();
                let request = get(&format!("/api/queries?{query}"));
                tokio::spawn(async move {
                    let started = tokio::time::Instant::now();
                    let response = router.oneshot(request).await.unwrap();
                    (response, started.elapsed())
                })
            })
            .collect();
        for query in [
            "",
            "from=1500&to=2500",
            "after=v1.0",
            "after=v1.0&from=0",
            "after=v1.1099511627776",
            "after=v1.0&sort=duration&order=asc",
        ] {
            let path = format!("/api/queries?{query}");
            tokio::time::timeout(LOG_OUTER, page_of(&router, &path))
                .await
                .expect("a read with no place answers at once");
        }
        for (query, waiting) in scans.iter().zip(waiting) {
            let (response, waited) = tokio::time::timeout(LOG_OUTER, waiting)
                .await
                .expect("each read answers within its wait")
                .unwrap();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{query}");
            assert!(waited >= crate::SCANNING_WAIT, "{query}: {waited:?}");
            assert_eq!(response.headers()[header::RETRY_AFTER], "1", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(refused["type"], "/problems/busy", "{query}");
            assert_eq!(
                refused["detail"],
                "2 reads of the query log that its indexes do not answer alone run at once, and \
                 this read got no place within 1 second. Try again in a second",
                "{query}"
            );
        }
        drop(held);
        assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
    }

    /// Counts, on this thread, the lines of the route that say a read waits for a place. A test
    /// on the runtime of one thread sees each such line of its handlers, written as the read
    /// joins the queue of the places.
    fn waits_seen() -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tracing::subscriber::DefaultGuard,
    ) {
        use tracing_subscriber::layer::SubscriberExt as _;
        struct Waits(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        struct Message(bool);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 |= field.name() == "message"
                    && format!("{value:?}") == "a read of the query log waits for a place";
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Waits {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut message = Message(false);
                event.record(&mut message);
                if message.0 {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        // The second dispatcher of `capture`, so a callsite met first on another thread is
        // still asked.
        drop(crate::testing::capture());
        let seen = std::sync::Arc::default();
        let subscriber = tracing_subscriber::registry().with(Waits(std::sync::Arc::clone(&seen)));
        (seen, tracing::subscriber::set_default(subscriber))
    }

    /// Wait until `seen` reaches `count`, up to `LOG_OUTER`.
    async fn reached(seen: &std::sync::atomic::AtomicUsize, count: usize) {
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while seen.load(std::sync::atomic::Ordering::SeqCst) < count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{count} reads never waited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The reads that wait for a place get one in the order that they came, as places are freed one
    /// at a time: an older waiter, then a page, then the count of new rows of the same filter. Each
    /// is in the queue before a place is freed, and two places held by the test between them show
    /// the order. A read that gave up left the queue and took no place, and every place comes back.
    /// Breaks: refuse at once where no place is free, and the older read answers 429. Give `qtype`
    /// no place, as an earlier change did, and the first read answers 200.
    #[tokio::test]
    async fn a_read_waits_its_turn_for_a_place() {
        let (waits, _seen) = waits_seen();
        let (_dir, state, _, _) = crate::testing::served();
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let one = std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap();
        let two = std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap();

        let gave_up = call(&router, get("/api/queries?qtype=AAAA"));
        let (status, _) = tokio::time::timeout(LOG_OUTER, gave_up)
            .await
            .expect("the read answers within its wait");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(waits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let read = |path: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, get(path)).await.0 })
        };
        // A place of the test, in the queue: polled once, it waits.
        let queued = || Box::pin(std::sync::Arc::clone(&scanning).acquire_owned());
        let zero = std::time::Duration::ZERO;
        let older = read("/api/queries?rcode=SERVFAIL");
        reached(&waits, 2).await;
        let mut between = queued();
        let polled = tokio::time::timeout(zero, between.as_mut()).await;
        assert!(polled.is_err(), "a place was free");
        let page = read("/api/queries?qtype=AAAA&limit=1");
        reached(&waits, 3).await;
        let mut last = queued();
        let polled = tokio::time::timeout(zero, last.as_mut()).await;
        assert!(polled.is_err(), "a place was free");
        let count = read("/api/queries?qtype=AAAA&after=v1.0");
        reached(&waits, 4).await;

        drop(one);
        let between = tokio::time::timeout(LOG_OUTER, between)
            .await
            .expect("the older read ends, and its place comes to the test")
            .unwrap();
        assert_eq!(older.await.unwrap(), StatusCode::OK);
        assert!(
            !page.is_finished(),
            "the page went before the place of the test"
        );
        drop(between);
        let last = tokio::time::timeout(LOG_OUTER, last)
            .await
            .expect("the page ends, and its place comes to the test")
            .unwrap();
        assert_eq!(page.await.unwrap(), StatusCode::OK);
        assert!(
            !count.is_finished(),
            "the count went before the place of the test"
        );
        drop(last);
        let counted = tokio::time::timeout(LOG_OUTER, count).await;
        assert_eq!(counted.expect("the count answers").unwrap(), StatusCode::OK);
        assert_eq!(scanning.available_permits(), 1);
        drop(two);
        assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
    }

    /// Two reads that scan hold both places while they read, on real readers that wait at the gate
    /// of the reader: one with a filter that once took no place, and one with `name_contains`. A
    /// third waits and is refused. A caller that goes away keeps its place until its read ends: the
    /// blocking read is not stopped. Breaks: drop the place before the read, and a place is free
    /// while the gate holds; give `qtype` no place, and the third read answers.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn reads_hold_their_places_while_they_read() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let gate = std::sync::Arc::new(
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::Reader).unwrap(),
        );

        let read = |path: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, get(path)).await })
        };
        let typed = read("/api/queries?qtype=AAAA");
        let named = read("/api/queries?name_contains=ads");
        // The wait of the gate blocks, so it runs off the thread that runs the handlers.
        let reached = tokio::task::spawn_blocking({
            let gate = std::sync::Arc::clone(&gate);
            move || gate.reached(LOG_OUTER)
        });
        assert!(reached.await.unwrap(), "no read reached the gate");
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while scanning.available_permits() > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a read took no place"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let third = call(&router, get("/api/queries?rcode=SERVFAIL"));
        let (status, body) = tokio::time::timeout(LOG_OUTER, third)
            .await
            .expect("the third read answers within its wait");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

        typed.abort();
        assert!(typed.await.unwrap_err().is_cancelled());
        assert_eq!(scanning.available_permits(), 0);

        // The last holder of the gate lets both reads go on.
        drop(gate);
        let (status, body) = tokio::time::timeout(LOG_OUTER, named)
            .await
            .expect("the read answers")
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while scanning.available_permits() < crate::SCANNING_AT_ONCE {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the place never came back"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        drop((telemetry, writer));
    }

    /// A redaction asked while the log opens clears nothing: the rows of the start keep their
    /// names once it is open. Break: a route that waits on the queue, which answers after the
    /// open and clears the names.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_redaction_while_the_log_opens_clears_nothing() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        for at in [1_000, 2_000] {
            telemetry
                .log
                .record(query_log::testing::row(query_log::QueryFacts {
                    name: Some(query_log::testing::name("www.example.com.")),
                    ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
                }));
        }
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, redaction()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/query-log-starting", "{body}");
        gate.release();
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        wait_for_rows(&router, 2).await;
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert!(
            rows.iter().all(|row| row["name"] == "www.example.com."),
            "{body}"
        );
        drop((telemetry, writer));
    }

    /// A redaction with too little room for what it can write answers 507 `no-room`, with both
    /// figures in its detail and no path of a file, and clears nothing. With room, the
    /// same redaction clears. Break: answer the refusal through `Problem::query_log`, and the
    /// status is 500.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_redaction_without_room_answers_no_room() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        telemetry
            .log
            .record(query_log::testing::row(query_log::QueryFacts {
                name: Some(query_log::testing::name("www.example.com.")),
                ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
            }));
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 1).await;
        {
            let _room =
                query_log::gate::Room::report(root.path(), query_log::gate::Reported::Free(1))
                    .unwrap();
            let (status, body) = call(&router, redaction()).await;
            assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], "/problems/no-room", "{body}");
            let detail = refused["detail"].as_str().unwrap();
            assert!(detail.contains("where 1 are free"), "{detail}");
            assert!(detail.contains("Nothing was cleared"), "{detail}");
            assert!(
                !detail.contains(&root.path().display().to_string()),
                "{detail}"
            );
            assert_eq!(
                telemetry.store.carrying(query_log::Column::Name).unwrap(),
                1
            );
        }
        let (status, body) = call(&router, redaction()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        drop((telemetry, writer));
    }

    /// A redaction of `client` before the log has read the privacy settings answers 503
    /// `privacy-not-read`, and the row of an earlier run keeps its client; after the first reload
    /// the same redaction clears that row. The document declares the type on the 503 of the
    /// route. Breaks: answer the refusal through `Problem::query_log`, and the status is 500.
    /// Leave out both checks of the store, and the first redaction clears the row. Leave the type
    /// out of the declaration, and the document does not name it.
    #[tokio::test]
    async fn a_redaction_of_clients_before_the_privacy_settings_answers_privacy_not_read() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        // A row with a client from an earlier run, which the next run finds waiting.
        {
            let earlier =
                query_log::TelemetryStore::open(root.path(), query_log::Retention::default())
                    .unwrap();
            earlier.store.reload(
                query_log::Retention::default(),
                query_log::Privacy::STORE_ALL,
            );
            earlier
                .log
                .record(query_log::testing::row(query_log::QueryFacts {
                    client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
                    ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
                }));
            let began = std::time::Instant::now();
            while earlier.store.carrying(query_log::Column::Client).unwrap() < 1 {
                assert!(began.elapsed() < LOG_OUTER, "the row was never written");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        let telemetry =
            query_log::TelemetryStore::start(root.path(), query_log::Retention::default());
        state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
        state.query_log = Some(telemetry.log.clone());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        let router = crate::testing::router(state, crate::Door::Socket);
        let clients = || {
            signed()
                .method("POST")
                .uri("/api/queries/redact")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"column":"client"}"#))
                .unwrap()
        };

        let (status, body) = call(&router, clients()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/privacy-not-read", "{body}");
        let detail = refused["detail"].as_str().unwrap();
        assert!(detail.contains("Nothing was cleared"), "{detail}");
        assert!(detail.contains("report this"), "{detail}");
        assert_eq!(
            telemetry.store.carrying(query_log::Column::Client).unwrap(),
            1
        );

        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        let (status, body) = call(&router, clients()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let cleared: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(cleared["rows"], 1, "{body}");

        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        let declared =
            document["paths"]["/api/queries/redact"]["post"]["responses"]["503"]["description"]
                .as_str()
                .unwrap_or_default();
        assert!(declared.contains("`privacy-not-read`"), "{declared}");
        drop((telemetry, writer));
    }

    /// After an open that failed, each route of the query log answers the 503 of a log that is
    /// not running, and not a 500. The control is the same routes on a log that opened. Break:
    /// `Off` answered as `storage`, and 500.
    #[tokio::test]
    async fn the_query_log_routes_answer_unavailable_after_a_failed_open() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let opened = crate::testing::router(state.clone(), crate::Door::Socket);
        for (status, _) in log_answers(&opened).await {
            assert_eq!(status, StatusCode::OK);
        }

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(query_log::FILE),
            b"not a database, not at all",
        )
        .unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(
            settled(&telemetry.store).await,
            query_log::Lifecycle::Failed
        );
        let router = crate::testing::router(state, crate::Door::Socket);
        for (status, kind) in log_answers(&router).await {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(kind, "/problems/unavailable");
        }
        drop((telemetry, writer));
    }

    /// Turning the names off while the log opens still says that the log may carry them, with
    /// no count: the count is not known, which is not zero. Break: `Starting` counted as zero,
    /// and the row is missing.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn turning_names_off_while_the_log_opens_reports_an_unknown_count() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still.len(), 1, "{body}");
        assert_eq!(still[0]["column"], "name");
        assert!(still[0].get("rows").is_none(), "{body}");
        gate.release();
        drop((telemetry, writer));
    }

    /// Turning a privacy setting off says how many rows still carry the value, and
    /// how to clear them. The setting alone does not erase the past.
    #[tokio::test]
    async fn turning_a_setting_off_says_what_is_still_there() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still.len(), 1, "{body}");
        assert_eq!(still[0]["column"], "name");
        assert_eq!(still[0]["rows"], 2);
        assert!(
            still[0]["clear_with"]
                .as_str()
                .unwrap_or_default()
                .contains("redact"),
            "{body}"
        );

        // A change that turns nothing off says nothing.
        let (_, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(applied.get("still_stored").is_none(), "{body}");
        drop(writer);
    }

    /// A redaction clears the column in the rows already written, keeps the rows,
    /// and says how many changed.
    #[tokio::test]
    async fn a_redaction_clears_the_old_rows() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let ask = |body: &str| {
            signed()
                .method("POST")
                .uri("/api/queries/redact")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        let (status, body) = call(&router, ask(r#"{"column":"name"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let done: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(done["column"], "name");
        assert_eq!(done["rows"], 2);
        assert_eq!(done["still_carried"], 0);

        // The rows are still there, without the name, and the client is untouched:
        // the two are separate decisions.
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        assert!(rows.iter().all(|row| row.get("name").is_none()), "{body}");
        assert!(
            rows.iter().all(|row| row["client"] == "192.0.2.7"),
            "{body}"
        );
        assert!(
            rows.iter().all(|row| row["client_name"] == "kids-tablet"),
            "{body}"
        );
        assert!(rows.iter().all(|row| row["via"] == "10.0.0.5"), "{body}");
        drop(writer);
    }

    /// An operator clears a column, because the log is theirs to manage. Asking for the
    /// client clears the address and the client name, which are one fact in two columns.
    #[tokio::test]
    async fn an_operator_can_clear_the_client_column() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"client"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let done: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(done["column"], "client");
        assert_eq!(done["rows"], 2);

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.get("client").is_none()), "{body}");
        // Both columns of the one fact, because a row that kept `kids-tablet` still says
        // which machine asked.
        assert!(rows.iter().all(|row| row.get("via").is_none()), "{body}");
        assert!(
            rows.iter().all(|row| row.get("client_name").is_none()),
            "{body}"
        );
        assert!(
            rows.iter().all(|row| row.get("client_group").is_none()),
            "{body}"
        );
        // The name is a separate decision and it is still there.
        assert!(rows.iter().all(|row| row["name"].is_string()), "{body}");
        drop(writer);
    }

    /// The upstream of a forwarded row comes back in its `Query`, and `name` covers it: turning
    /// names off counts a row that holds an upstream alone as still carrying a name, and the
    /// redaction of `name` clears it. Breaks: leave the upstream out of `carrying`, and the count
    /// is 2. Leave it out of the redaction, and the row keeps it.
    #[tokio::test]
    async fn the_upstream_comes_back_and_the_name_covers_it() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        // A third row with an upstream and no name, which only the upstream makes a row that
        // carries a name.
        state
            .query_log
            .as_ref()
            .expect("a query log")
            .record(query_log::testing::row(query_log::QueryFacts {
                upstream: Some(query_log::testing::upstream("192.0.2.54:53")),
                ..query_log::testing::facts(3_000, 1, 0, query_log::Source::Forwarded)
            }));
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 3).await;

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        let upstream_of = |name: &str| {
            rows.iter()
                .find(|row| row["name"] == name)
                .and_then(|row| row.get("upstream").cloned())
        };
        assert_eq!(
            upstream_of("two.example."),
            Some(serde_json::json!("192.0.2.53:53"))
        );
        assert_eq!(upstream_of("one.example."), None, "{body}");

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still[0]["column"], "name");
        assert_eq!(still[0]["rows"], 3, "{body}");

        let redact = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap();
        let (status, body) = call(&router, redact).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 3, "{body}");
        assert!(
            rows.iter().all(|row| row.get("upstream").is_none()),
            "{body}"
        );
        drop(writer);
    }

    /// Keeping is the default: turning a setting off says what is still there and
    /// changes nothing about the rows.
    #[tokio::test]
    async fn keeping_is_what_happens_without_a_redaction() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        call(&router, patch(r#"{"store_names":false}"#)).await;

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        assert!(
            rows.iter().all(|row| row["name"].is_string()),
            "turning the setting off erased the past: {body}"
        );
        drop(writer);
    }

    /// An hour counted with `store_names` off holds blocks and no names, so the list of the most
    /// blocked says `exact: false` and puts those blocks in `other`. The hour comes after
    /// `names_since`, so `names_missing` says it too.
    #[tokio::test]
    async fn top_blocked_is_not_exact_after_an_hour_counted_with_names_off() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;
        // The hour of the fixture is folded with its names, as the writer's own pass does.
        {
            let (store, log) = (store.clone(), log.clone());
            tokio::task::spawn_blocking(move || store.fold_now(&log))
                .await
                .unwrap()
                .unwrap();
        }

        call(&router, patch(r#"{"store_names":false}"#)).await;
        // A new hour, after the hour of the fixture.
        log.record(query_log::testing::row(query_log::testing::facts(
            3_600_000 + 1,
            1,
            0,
            query_log::Source::Blocked,
        )));
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(blocked["exact"], false, "{body}");
        assert_eq!(
            blocked["names"],
            serde_json::json!([
                {"key": "one.example.", "blocked": 1},
                {"key": "other", "blocked": 1}
            ]),
            "{body}"
        );
        assert_eq!(blocked["names_missing"], true, "{body}");
        drop(writer);
    }

    /// A column this build does not know is refused, and a viewer cannot clear
    /// anything.
    #[tokio::test]
    async fn a_redaction_is_checked_and_needs_a_role_that_writes() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);

        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"qtype"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        drop(writer);

        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        drop(writer);
    }

    /// A body that is not an object of settings is refused before anything is
    /// submitted.
    #[tokio::test]
    async fn a_body_that_is_not_settings_is_refused() {
        let (_dir, router, manager) = served();
        for body in [
            "[1,2,3]",
            "{}",
            "not json at all",
            r#"{"forwarders":{"a":1}}"#,
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{body} was accepted: {answer}"
            );
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// The text of `server.toml` in the revision that runs.
    fn server_text(manager: &config::ConfigManager) -> String {
        let revision = manager.generations().current().unwrap().unwrap();
        String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned()
    }

    /// `null` takes a setting out of `server.toml`, a key of `[zones]` too, and puts back the
    /// commented line of the default file where the setting was, with the prose above it. The read
    /// then gives the default, and the header of `[zones]` stays. A second `null` finds nothing to
    /// take out and spends no revision. A setting with no default, `root_hints`, goes, and the
    /// read gives `null`: the default file documents it in prose alone, so no line comes back.
    #[tokio::test]
    async fn a_null_puts_the_default_back_with_its_commented_line() {
        let (_dir, router, manager) = served();
        let shipped = server_text(&manager);
        let set = r#"{"max_retries": 4, "zones.retry": 60, "root_hints": ["192.0.2.53"]}"#;
        let (status, body) = call(&router, patch(set)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let unset = r#"{"max_retries": null, "zones.retry": null, "root_hints": null}"#;
        let (status, body) = call(&router, patch(unset)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = manager.generations().current().unwrap();
        let text = server_text(&manager);
        assert_eq!(text, shipped.replace("\n# [zones]\n", "\n[zones]\n"));
        assert!(
            text.contains("#: Between 0 and 10.\n\n# max_retries = 2\n"),
            "{text}"
        );
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["max_retries"], 2, "{body}");
        assert_eq!(read["zones"]["retry"], 900, "{body}");
        assert!(read["root_hints"].is_null(), "{body}");
        let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A `null` beside comments that do not read as TOML once the `#` is off takes the setting
    /// out and keeps both comments, and the read gives the default. The comments of a valid file
    /// that a `PUT` took, `# max_retries = =` and `# max_retries.a = 1`, panicked the edit of this
    /// `PATCH` in `toml_edit` 0.23.10, and the answer was a 500 (`config::toml_text`).
    #[tokio::test]
    async fn a_null_beside_comments_that_do_not_read_puts_the_default_back() {
        let (_dir, router, manager) = served();
        let comments = "# max_retries = =\n# max_retries.a = 1\n";
        put_server(&router, &format!("max_retries = 3\n{comments}")).await;
        let held = manager.generations().current().unwrap().unwrap();
        let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(server_text(&manager), comments);
        assert_eq!(manager.generations().current().unwrap(), Some(held + 1));
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["max_retries"], 2, "{body}");
    }

    /// A `null` and a value in one body are one revision, and a refusal of either leaves both
    /// undone. A `null` of a key that `server.toml` cannot hold is the 422 of an unknown key, a
    /// `null` of `zones` is a 422 whether the file holds it or not, and a `null`
    /// inside an array is a 400 that names it.
    #[tokio::test]
    async fn a_null_and_a_value_are_one_revision() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"minimum_ttl": 60}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = manager.generations().current().unwrap();
        let held = server_text(&manager);
        for (body, refused) in [
            (
                r#"{"max_retries": 99, "minimum_ttl": null}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"max_retries": 4, "nosuch": null}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"forwarders": ["192.0.2.1", null]}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, refused, "{body}: {answer}");
        }
        let (_, answer) = call(&router, patch(r#"{"forwarders": ["192.0.2.1", null]}"#)).await;
        assert!(answer.contains("holds null"), "{answer}");
        // A table of the file is refused whole, also where the file does not hold it.
        let (status, answer) = call(&router, patch(r#"{"zones": null}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("is a table"), "{answer}");
        let (_, answer) = call(&router, patch(r#"{"nosuch": null}"#)).await;
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["setting"], "nosuch", "{answer}");
        assert!(answer.contains("unknown field"), "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), before);
        let (status, body) =
            call(&router, patch(r#"{"max_retries": 4, "minimum_ttl": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let revision = manager.generations().current().unwrap();
        assert_eq!(applied["revision"].as_u64(), revision, "{body}");
        let text = server_text(&manager);
        // Both changes in the one revision after the one that held `minimum_ttl = 60`.
        assert_eq!(
            text,
            held.replace("\nminimum_ttl = 60\n", "\n# minimum_ttl = 0\n")
                .replace("\n# max_retries = 2\n", "\nmax_retries = 4\n")
        );
    }

    /// A `PUT` of `server.toml` with this text, which must apply.
    async fn put_server(router: &Router, text: &str) {
        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .header("content-type", "text/plain")
            .body(Body::from(text.to_string()))
            .unwrap();
        let (status, body) = call(router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A list of forwards replaces the `[[forward]]` blocks of `server.toml`. The list that the
    /// read gave, with each default filled in, keeps the bytes and spends no revision. A new list
    /// writes blocks with `suffix` first and no line for a key at its default, keeps the comment
    /// above each block by place as the count stays and shrinks, and reads back as sent. With a
    /// scalar, it is one revision. An empty list and `null` take every block out.
    #[tokio::test]
    async fn a_list_of_forwards_replaces_the_blocks() {
        let (_dir, router, manager) = served();
        let text = "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"a.lan\"\n# in a\n\
                    to = [\"192.0.2.1\"]\n\n# second\n[[forward]]\nsuffix = \"b.lan\"\n\
                    to = [\"192.0.2.2\"] # in b\n";
        put_server(&router, text).await;
        let held = server_text(&manager);
        let revision = manager.generations().current().unwrap();
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["forward"][0]["dnssec"], "validate", "{body}");
        let same = serde_json::json!({ "forward": read["forward"] }).to_string();
        let (status, answer) = call(&router, patch(&same)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);

        let two = r#"{"forward": [{"to": ["192.0.2.3"], "dnssec": "validate", "suffix": "c.lan"},
                                  {"suffix": "d.lan", "to": ["192.0.2.4"], "dnssec": "insecure"}]}"#;
        let (status, answer) = call(&router, patch(two)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            server_text(&manager),
            "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.4\"]\ndnssec = \"insecure\"\n"
        );
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["forward"][0]["suffix"], "c.lan.", "{body}");
        assert_eq!(read["forward"][1]["dnssec"], "insecure", "{body}");

        let one = r#"{"max_retries": 5, "forward": [{"suffix": "e.lan", "to": ["192.0.2.5"]}]}"#;
        let before = manager.generations().current().unwrap().unwrap();
        let (status, answer) = call(&router, patch(one)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        assert_eq!(
            server_text(&manager),
            "max_retries = 5\n\n# first\n[[forward]]\nsuffix = \"e.lan\"\nto = [\"192.0.2.5\"]\n"
        );
        for empty in [r#"{"forward": []}"#, r#"{"forward": null}"#] {
            let (status, answer) = call(&router, patch(one)).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            let (status, answer) = call(&router, patch(empty)).await;
            assert_eq!(status, StatusCode::OK, "{empty}: {answer}");
            let text = server_text(&manager);
            assert_eq!(text, "max_retries = 5\n\n# first\n", "{empty}");
        }
    }

    /// A list of negative trust anchors that the read gave goes back as no change, though the read
    /// spells `until` in UTC as a string and the file wrote it as a TOML date. A new `until` more
    /// than 7 days ahead is a 422, and the file stays.
    #[tokio::test]
    async fn a_list_of_anchors_read_back_is_no_change() {
        let (_dir, router, manager) = served();
        let ahead = |days: u64| {
            let at = std::time::SystemTime::now() + std::time::Duration::from_secs(days * 86_400);
            file_io::moment::to_datetime(at).to_string()
        };
        let text = format!(
            "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\nuntil = {}\n",
            ahead(1)
        );
        put_server(&router, &text).await;
        let held = server_text(&manager);
        let revision = manager.generations().current().unwrap();
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            read["negative_trust_anchor"][0]["suffix"], "broken.example.",
            "{body}"
        );
        let same = serde_json::json!({ "negative_trust_anchor": read["negative_trust_anchor"] });
        let (status, answer) = call(&router, patch(&same.to_string())).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);
        let far = serde_json::json!({ "negative_trust_anchor":
            [{"suffix": "broken.example", "until": ahead(8)}] });
        let (status, answer) = call(&router, patch(&far.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("7 days"), "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A list of objects is refused where the file cannot take it, and refused whole: an unknown
    /// key of an entry is a 422 that names `forward`, a nested object and a list that mixes objects
    /// with values are a 400, 33 forwards are a 422, and a list of objects for `rebind_allow` is a
    /// 400. A bad entry beside a scalar leaves both undone, and no revision is spent.
    #[tokio::test]
    async fn a_bad_list_of_forwards_is_refused_whole() {
        let (_dir, router, manager) = served();
        let held = server_text(&manager);
        let before = manager.generations().current().unwrap();
        let many: Vec<serde_json::Value> = (0..33)
            .map(|at| serde_json::json!({"suffix": format!("s{at}.lan"), "to": ["192.0.2.1"]}))
            .collect();
        let many = serde_json::json!({ "forward": many }).to_string();
        for (body, refused) in [
            (
                r#"{"max_retries": 5, "forward": [{"suffix": "a.lan", "to": ["192.0.2.1"], "nosuch": 1}]}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, 3]}"#,
                StatusCode::BAD_REQUEST,
            ),
            (many.as_str(), StatusCode::UNPROCESSABLE_ENTITY),
            (
                r#"{"rebind_allow": [{"suffix": "a.lan"}]}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, refused, "{body}: {answer}");
            if status == StatusCode::UNPROCESSABLE_ENTITY {
                assert!(answer.contains("forward"), "{answer}");
            }
        }
        let (_, answer) = call(&router, patch(r#"{"rebind_allow": [{"a": 1}]}"#)).await;
        assert!(answer.contains("takes no tables"), "{answer}");
        // A key of an entry is named by its place, and a null inside its list says so.
        for (body, said) in [
            (
                r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, {"suffix": "b.lan", "to": ["192.0.2.1", null]}]}"#,
                "forward[1].to holds null in its list",
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
                "forward[0].to was sent as a value this body cannot carry",
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": [18446744073709551615]}]}"#,
                "forward[0].to was sent as a value this body cannot carry",
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
            assert!(answer.contains(said), "{body}: {answer}");
        }
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    mod client_keys;
}
