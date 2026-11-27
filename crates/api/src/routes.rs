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
use crate::{ApiState, WRITE_TIMEOUT, auth, setup as setup_token};

#[path = "routes/blocking_sources.rs"]
mod blocking_sources;
#[path = "routes/blocking_state.rs"]
mod blocking_state;
#[path = "routes/files.rs"]
mod files;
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
#[path = "routes/revisions.rs"]
mod revisions;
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
use files::still_carried;
pub use files::{ClientGroup, ClientPolicy, ClientRow, settings_payload};
pub(crate) use files::{ServerPatch, replace_payload};
// The tests of `settings_file` read these at the path that they had in this module.
#[cfg(test)]
pub(crate) use files::{
    clients_file_at, clients_file_on, file_text, file_text_at, patch_file, replace_file,
    running_bytes, running_bytes_of,
};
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
pub use revisions::{RevisionPage, RevisionRow};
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
            get(files::read_server)
                .patch(files::patch_server)
                .put(files::replace_server),
        )
        .route(
            "/node",
            get(files::read_node)
                .patch(files::patch_node)
                .put(files::replace_node),
        )
        .route(
            "/blocking",
            get(files::read_blocking)
                .patch(files::patch_blocking)
                .put(files::replace_blocking),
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
        .route("/revisions", get(revisions::revisions))
        .route("/revisions/{revision}/rollback", post(revisions::rollback))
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
            get(files::clients)
                .patch(files::patch_clients)
                .put(files::replace_clients),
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
        files::read_server,
        files::patch_server,
        files::replace_server,
        files::read_node,
        files::patch_node,
        files::replace_node,
        files::read_blocking,
        files::patch_blocking,
        files::replace_blocking,
        files::patch_clients,
        files::replace_clients,
        crate::dry_run::check_server,
        crate::dry_run::check_node,
        crate::dry_run::check_blocking,
        crate::dry_run::check_clients,
        read_accounts,
        create_account,
        patch_account,
        delete_account,
        account_history,
        revisions::revisions,
        revisions::rollback,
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
        files::clients,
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
#[path = "routes/write_charge_tests.rs"]
mod write_charge_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/account_failures_tests.rs"]
mod account_failures_tests;

#[cfg(test)]
#[path = "routes/target_tests.rs"]
mod target_tests;

#[cfg(test)]
mod tests;
