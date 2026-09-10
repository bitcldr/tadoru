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
//! default from ever reaching anybody (`01-storage-roots.md`).
//!
//! See `docs/03-config-store-and-api/09-http-api.md`.

use std::path::PathBuf;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use config::{Command, CommandError, Payload};
use serde::Serialize;

use crate::problem::Problem;
use crate::{ApiState, WRITE_TIMEOUT, auth, setup as setup_token};

/// Every route under `/api`.
pub fn router() -> Router<ApiState> {
    Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(openapi))
        .route(
            "/server",
            get(read_server).patch(patch_server).put(replace_server),
        )
        .route("/node", get(read_node).patch(patch_node).put(replace_node))
        .route("/revisions", get(revisions))
        .route("/revisions/{revision}/rollback", post(rollback))
        .route("/users", get(read_users).patch(patch_users))
        .route("/setup", post(setup))
        .route("/session", post(log_in).delete(log_out))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{token}", axum::routing::delete(revoke_token))
        .route("/users/{user}/password", axum::routing::put(set_password))
        .route("/queries", get(queries))
        .route("/queries/redact", post(redact))
        .route("/stats/hourly", get(hourly))
        .route("/stats/top", get(top))
}

/// What the paths are, for the test that asserts the schema covers them.
pub const PATHS: &[&str] = &[
    "/api/health",
    "/api/openapi.json",
    "/api/server",
    "/api/node",
    "/api/users",
    "/api/revisions",
    "/api/revisions/{revision}/rollback",
    "/api/setup",
    "/api/session",
    "/api/tokens",
    "/api/tokens/{token}",
    "/api/users/{user}/password",
    "/api/queries",
    "/api/queries/redact",
    "/api/stats/hourly",
    "/api/stats/top",
];

/// Whether the server is answering, and what it is answering with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Health {
    /// Always `true` in a response: a server that cannot answer this does not
    /// answer at all, which is the only honest liveness check.
    pub live: bool,
    /// The generation the query path is using.
    pub revision: u64,
    /// The addresses this node answers DNS on.
    pub listen: Vec<String>,
    /// How many upstreams are configured.
    pub upstreams: usize,
    /// The newest change that was refused, when there is one.
    ///
    /// A monitoring system asks this: something tried to change the
    /// configuration and the server would not have it. Without it, a refusal
    /// lives only in a log line nobody is reading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<Failure>,
}

/// A change the server refused.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Failure {
    pub revision: u64,
    pub problem: String,
    pub at: i64,
}

/// Liveness, and what is running.
#[utoipa::path(
    get,
    path = "/api/health",
    responses((status = 200, body = Health, description = "The server is answering")),
)]
async fn health(State(state): State<ApiState>) -> axum::response::Response {
    let snapshot = state.live.snapshot();

    // On a blocking thread, because SQLite is synchronous. One row, found by an
    // index, so a monitoring system polling this costs almost nothing
    // (`08-state-stores.md`).
    let config = std::sync::Arc::clone(&state.config);
    let refused = tokio::task::spawn_blocking(move || config.last_failure()).await;
    let last_failure = match refused {
        Ok(Ok(Some(row))) => row.problem.map(|problem| Failure {
            revision: row.revision,
            problem,
            at: row.finished_at.unwrap_or(row.received_at),
        }),
        Ok(Ok(None)) => None,
        // A history that cannot be read is not a server that cannot answer. The
        // liveness answer is the point of this endpoint, so it still answers,
        // and the log carries the reason.
        Ok(Err(error)) => {
            tracing::warn!(%error, "could not read the last refusal for /health");
            None
        }
        Err(error) => {
            tracing::warn!(%error, "the read of the last refusal did not finish");
            None
        }
    };

    tagged(
        snapshot.revision,
        Json(Health {
            live: true,
            revision: snapshot.revision,
            listen: snapshot
                .node
                .listen()
                .iter()
                .map(ToString::to_string)
                .collect(),
            upstreams: snapshot.server.forwarders().len(),
            last_failure,
        }),
    )
}

/// A read, with the revision it answered from as its entity tag.
///
/// This is where a client gets the value it sends back in `If-Match`. Reading it
/// from somewhere else, such as a second call to `/health`, races with whatever
/// else is changing the configuration. Found by review.
fn tagged(revision: u64, body: impl IntoResponse) -> axum::response::Response {
    ([(header::ETAG, format!("\"{revision}\""))], body).into_response()
}

/// The OpenAPI document for this API.
#[utoipa::path(
    get,
    path = "/api/openapi.json",
    responses((status = 200, description = "The OpenAPI document")),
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

/// How this server resolves.
#[utoipa::path(
    get,
    path = "/api/server",
    responses((status = 200, description = "The resolver settings that are running")),
)]
async fn read_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    // From the snapshot, so this answers what the server is using rather than what
    // is on disk. The two differ for the moment between a write and its
    // activation, which is exactly when somebody is watching.
    let snapshot = state.live.snapshot();
    tagged(
        snapshot.revision,
        Json(config::raw::Server::from(&snapshot.server)),
    )
}

/// What this machine does.
#[utoipa::path(
    get,
    path = "/api/node",
    responses((status = 200, description = "The node settings that are running")),
)]
async fn read_node(State(state): State<ApiState>, headers: HeaderMap) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    tagged(
        snapshot.revision,
        Json(config::raw::Node::from(&snapshot.node)),
    )
}

/// Who can use the management interface.
#[utoipa::path(
    get,
    path = "/api/users",
    responses(
        (status = 200, description = "The identities and roles that are running"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, description = "A role that may not read this"),
    ),
)]
async fn read_users(State(state): State<ApiState>, headers: HeaderMap) -> axum::response::Response {
    // Identities and roles, and nothing that proves one: the verifiers are in
    // `auth.sqlite` and no endpoint reads them out (ADR-012).
    let caller = match auth::reader(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_users() {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    tagged(
        snapshot.revision,
        Json(config::raw::Users::from(&snapshot.users)),
    )
}

/// Change who exists, or what they may do.
#[utoipa::path(
    patch,
    path = "/api/users",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Applied, with the revision it became"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, description = "A role that may not change who exists"),
        (status = 422, body = Problem, description = "A name or a role the server cannot use"),
    ),
)]
async fn patch_users(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Changing who exists is more than changing a setting, so it takes the role
    // that says so. An operator can point this server somewhere else; only an
    // administrator can decide who is allowed to.
    if let Err(problem) = caller.may_manage_users() {
        return problem.into_response();
    }
    patch_file(
        &state,
        &headers,
        config::users::FILE,
        &body,
        &caller,
        Vec::new(),
    )
    .await
}

/// Change the settings this names, and leave the rest of the file alone.
#[utoipa::path(
    patch,
    path = "/api/server",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Applied, with the revision it became"),
        (status = 400, body = Problem, description = "A body or a header this cannot read"),
        (status = 409, body = Problem, description = "A revision that has moved, or a change already refused"),
        (status = 422, body = Problem, description = "A setting the server cannot use"),
        (status = 503, body = Problem, description = "Not settled inside the write timeout, and the outcome is unknown"),
    ),
)]
async fn patch_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Which settings this change turns off, decided before it applies because that
    // is when the old value is still readable. The counting happens after, so a row
    // written in between is in the number (`12-privacy-levels.md`).
    let turned_off = turning_off(&state, &body);
    patch_file(
        &state,
        &headers,
        config::server::FILE,
        &body,
        &caller,
        turned_off,
    )
    .await
}

/// Which privacy settings this change turns off.
///
/// Read before the change applies, because that is when the value it replaces is
/// still there. Empty when the body turns nothing off.
fn turning_off(state: &ApiState, body: &str) -> Vec<state::telemetry::Column> {
    let Ok(asked) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let running = state.live.snapshot();

    let mut turned_off = Vec::new();
    for (setting, column, was_on) in [
        (
            "store_names",
            state::telemetry::Column::Name,
            running.server.store_names(),
        ),
        (
            "store_clients",
            state::telemetry::Column::Client,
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
async fn still_carried(
    state: &ApiState,
    columns: Vec<state::telemetry::Column>,
) -> Vec<StillStored> {
    if columns.is_empty() {
        return Vec::new();
    }
    let clear_with = String::from("POST /api/queries/redact");
    let Some(store) = state.queries.clone() else {
        return columns
            .into_iter()
            .map(|column| StillStored {
                column: column.label().to_string(),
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
                    column: column.label().to_string(),
                    rows: Some(rows),
                    clear_with: clear_with.clone(),
                }),
                Err(error) => {
                    tracing::warn!(%error, "could not count what the query log still carries");
                    Some(StillStored {
                        column: column.label().to_string(),
                        rows: None,
                        clear_with: clear_with.clone(),
                    })
                }
            })
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "the count of what the query log carries did not finish");
            Vec::new()
        }
    }
}

#[utoipa::path(
    patch,
    path = "/api/node",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Applied, with the revision it became"),
        (status = 400, body = Problem, description = "A body or a header this cannot read"),
        (status = 409, body = Problem, description = "A revision that has moved, or a change already refused"),
        (status = 422, body = Problem, description = "A setting the server cannot use"),
        (status = 503, body = Problem, description = "Not settled inside the write timeout, and the outcome is unknown"),
    ),
)]
async fn patch_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    patch_file(
        &state,
        &headers,
        config::node::FILE,
        &body,
        &caller,
        Vec::new(),
    )
    .await
}

/// Replace the whole file with the text in the body.
#[utoipa::path(
    put,
    path = "/api/server",
    request_body = String,
    responses(
        (status = 200, description = "Applied, with the revision it became"),
        (status = 400, body = Problem, description = "A body or a header this cannot read"),
        (status = 409, body = Problem, description = "A revision that has moved, or a change already refused"),
        (status = 422, body = Problem, description = "A file the server cannot use"),
        (status = 503, body = Problem, description = "Not settled inside the write timeout, and the outcome is unknown"),
    ),
)]
async fn replace_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let payload = Payload::ReplaceFile {
        path: PathBuf::from(config::server::FILE),
        content: body,
    };
    apply(&state, &headers, payload, &caller).await
}

#[utoipa::path(
    put,
    path = "/api/node",
    request_body = String,
    responses(
        (status = 200, description = "Applied, with the revision it became"),
        (status = 400, body = Problem, description = "A body or a header this cannot read"),
        (status = 409, body = Problem, description = "A revision that has moved, or a change already refused"),
        (status = 422, body = Problem, description = "A file the server cannot use"),
        (status = 503, body = Problem, description = "Not settled inside the write timeout, and the outcome is unknown"),
    ),
)]
async fn replace_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let payload = Payload::ReplaceFile {
        path: PathBuf::from(config::node::FILE),
        content: body,
    };
    apply(&state, &headers, payload, &caller).await
}

/// What a first boot is asked for: the token, and who the first administrator is.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Setup {
    /// The token from the file in the state root.
    pub token: String,
    /// The name the first administrator will have.
    pub user: String,
    pub password: String,
}

/// Who somebody is, after they proved it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Identity {
    pub user: String,
    pub role: String,
    /// The value a page echoes in the `x-csrf-token` header, for a session. A
    /// bearer token needs none, because a browser does not send one by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
}

/// Create the first administrator, once, with the setup token (ADR-008).
#[utoipa::path(
    post,
    path = "/api/setup",
    request_body = Setup,
    responses(
        (status = 200, body = Identity, description = "The first administrator now exists"),
        (status = 401, body = Problem, description = "Not the setup token, or it is spent"),
        (status = 422, body = Problem, description = "A name this server will not carry"),
    ),
)]
async fn setup(
    State(state): State<ApiState>,
    Json(asked): Json<Setup>,
) -> axum::response::Response {
    let now = now_seconds();
    let presented = ariadne_core::Secret::new(asked.token);
    let Some(token) = ariadne_core::Presented::parse(presented.expose()) else {
        return Problem::bad_request("that is not a setup token").into_response();
    };
    if let Err(problem) = state.attempts.allow(&token.id) {
        return problem.into_response();
    }

    // The name is checked here, before anything is written, so a name this server
    // will not carry does not spend the token.
    let name = asked.user.trim().to_string();
    if let Err(error) = config::Users::check_name(&name) {
        return Problem::invalid(&error).into_response();
    }
    if asked.password.len() < PASSWORD_LENGTH {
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
    let spent_id = token.id.clone();
    let checked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = token.id.clone();
        let secret = token.secret.clone();
        tokio::task::spawn_blocking(move || {
            Ok::<bool, state::StoreError>(auth.token(&id)?.is_some_and(|row| {
                row.kind == state::TokenKind::Setup
                    && row.usable_at(now)
                    && ariadne_core::token_matches(&secret, &row.verifier)
            }))
        })
        .await
    };
    match checked {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            state.attempts.failed(&spent_id);
            return refuse_setup().into_response();
        }
        Ok(Err(error)) => {
            return Problem::storage("The setup token could not be read", error).into_response();
        }
        Err(error) => {
            return Problem::storage("The setup token could not be read", error).into_response();
        }
    }

    // Now the identity, and then the credential. They live in two databases, so
    // they cannot share a transaction. The identity goes first: a failure between
    // them leaves an identity nobody can log in as and a token still unspent, so a
    // retry finishes the job. The other order spends the token and leaves an
    // installation nobody can get into.
    let config = std::sync::Arc::clone(&state.config);
    let owner = name.clone();
    let written =
        tokio::task::spawn_blocking(move || first_administrator(&config, &owner, now)).await;
    match written {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Problem::from(&error).into_response(),
        Err(error) => {
            return Problem::storage("The first administrator could not be written", error)
                .into_response();
        }
    }

    // Hashing is deliberately slow, so it goes to a blocking thread, and it takes a
    // permit first: argon2id asks for 19 MiB a time, and a caller who can start any
    // number of them at once can take the machine's memory instead of guessing a
    // password. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let secret = ariadne_core::Secret::new(asked.password);
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let redeemed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // The check above is repeated here, inside the step that spends the token,
        // because another request can have spent it in between.
        let Some(row) = auth.token(&token.id)? else {
            return Ok(None);
        };
        if row.kind != state::TokenKind::Setup
            || !row.usable_at(now)
            || !ariadne_core::token_matches(&token.secret, &row.verifier)
        {
            return Ok(None);
        }
        let verifier = match ariadne_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };
        Ok(auth
            .redeem_setup_token(&row.id, &name, &verifier, now)?
            .then_some(name))
    })
    .await;

    match redeemed {
        Ok(Ok(Some(name))) => {
            // The file goes with the row, so the state root does not keep a secret
            // that no longer works.
            if let Err(error) = setup_token::forget(&state.config.roots().state.path, &state.auth) {
                tracing::warn!(%error, "the setup token was redeemed and its file stayed");
            }
            tracing::info!(user = %name, "the first administrator was created");
            Json(Identity {
                user: name,
                role: config::Role::Admin.label().to_string(),
                csrf: None,
            })
            .into_response()
        }
        Ok(Ok(None)) => {
            state.attempts.failed(&spent_id);
            refuse_setup().into_response()
        }
        Ok(Err(refusal)) => refusal.into_problem().into_response(),
        Err(error) => {
            Problem::storage("The credential could not be written", error).into_response()
        }
    }
}

/// The shortest password this server accepts.
///
/// Twelve, and no rules about which characters. Length is what makes a password
/// hard to guess, and a rule about punctuation mostly makes people write it down.
pub const PASSWORD_LENGTH: usize = 12;

/// Why the credential could not be written.
#[derive(Debug)]
enum Refusal {
    Store(state::StoreError),
    Hashing(String),
}

impl Refusal {
    fn into_problem(self) -> Problem {
        match self {
            Self::Store(error) => Problem::storage("The credential could not be written", error),
            Self::Hashing(problem) => Problem::storage("The password could not be hashed", problem),
        }
    }
}

impl From<state::StoreError> for Refusal {
    fn from(error: state::StoreError) -> Self {
        Self::Store(error)
    }
}

/// Put the first administrator in `users.toml`, through the write path.
///
/// A command like any other, because it is a configuration change (ADR-005). The
/// file may not be there at all, and then this creates it with its documented
/// prose and the one entry.
fn first_administrator(
    config: &config::ConfigManager,
    name: &str,
    now: i64,
) -> Result<(), CommandError> {
    let entry = format!(
        "[user.{name:?}]\nrole = \"{}\"\n",
        config::Role::Admin.label()
    );
    let path = PathBuf::from(config::users::FILE);

    let (outcomes, ()) = config.apply_all(
        |revision| {
            let files = config.files_of(revision)?;
            let payload = if files.contains_key(&path) {
                Payload::Set {
                    path: path.clone(),
                    // Quoted, because a name may hold a dot and a key path is
                    // parsed the way TOML parses one.
                    setting: format!("user.{name:?}.role"),
                    value: format!("{:?}", config::Role::Admin.label()),
                }
            } else {
                Payload::CreateFile {
                    path: path.clone(),
                    content: format!("{}\n{entry}", config::ConfigFile::Users.default_text()),
                }
            };
            Ok((
                vec![Command {
                    id: config::command_id_for_key("setup", name, &payload),
                    origin: config::ChangeOrigin::Api {
                        user: String::from("setup"),
                    },
                    revision: None,
                    payload,
                }],
                (),
            ))
        },
        now,
    )?;

    for outcome in outcomes {
        if let config::CommandOutcome::Refused(_, problem) = outcome {
            return Err(CommandError::Invalid(config::ConfigError::invalid(
                std::path::Path::new(config::users::FILE),
                "user",
                problem,
            )));
        }
    }
    Ok(())
}

/// What a login is asked for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Login {
    pub user: String,
    pub password: String,
}

/// Log in, and get a session cookie.
#[utoipa::path(
    post,
    path = "/api/session",
    request_body = Login,
    responses(
        (status = 200, body = Identity, description = "Logged in, with the cookie set"),
        (status = 401, body = Problem, description = "Those are not credentials this server knows"),
        (status = 429, body = Problem, description = "Too many failed attempts"),
    ),
)]
async fn log_in(
    State(state): State<ApiState>,
    Json(asked): Json<Login>,
) -> axum::response::Response {
    let now = now_seconds();
    let name = asked.user.trim().to_string();
    if let Err(problem) = state.attempts.allow(&name) {
        return problem.into_response();
    }

    // Whether this name is in the running configuration at all. The verifier is
    // read either way, so a name that does not exist costs the same time as a
    // wrong password: answering faster for one of them says which half was wrong.
    let role = state
        .live
        .snapshot()
        .users
        .get(&name)
        .map(|user| user.role());

    let auth = std::sync::Arc::clone(&state.auth);
    let password = ariadne_core::Secret::new(asked.password);
    let user = name.clone();
    // A permit before the hash, because argon2id asks for 19 MiB each time and a
    // caller can start as many logins as they like. Found by review.
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let stored = auth.credential(&user)?;
        // A name with no credential is hashed against a verifier of our own, so
        // the answer takes as long as a real one. Without this, a name that does
        // not exist answers at once and a probe learns which names do.
        let verifier = stored
            .map(|(verifier, _)| verifier)
            .unwrap_or_else(|| ABSENT_VERIFIER.clone());
        Ok::<bool, state::StoreError>(
            ariadne_core::verify_password(&password, &verifier).unwrap_or(false),
        )
    })
    .await;

    let matched = match checked {
        Ok(Ok(matched)) => matched,
        Ok(Err(error)) => {
            return Problem::storage("The credential could not be read", error).into_response();
        }
        Err(error) => {
            return Problem::storage("The credential could not be read", error).into_response();
        }
    };

    let Some(role) = role.filter(|_| matched) else {
        state.attempts.failed(&name);
        return Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Those are not credentials this server knows",
            "the name or the password is wrong",
        )
        .into_response();
    };
    state.attempts.succeeded(&name);

    let (presented, whole) = ariadne_core::Presented::generate();
    let csrf = ariadne_core::Secret::generate(32);
    let session = state::Session {
        id: presented.id.clone(),
        verifier: ariadne_core::hash_token(&presented.secret),
        user: name.clone(),
        csrf: csrf.expose().to_string(),
        created_at: now,
        expires_at: now.saturating_add(auth::SESSION_LIFETIME),
    };
    if let Err(error) = state.auth.put_session(&session) {
        return Problem::storage("The session could not be started", error).into_response();
    }
    // Housekeeping, not enforcement: the read refuses an expired session, and this
    // keeps the table from growing for ever.
    let _ = state.auth.prune_sessions(now);

    let cookie = format!(
        "{}={}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={}",
        auth::COOKIE,
        whole.expose(),
        auth::SESSION_LIFETIME
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(Identity {
            user: name,
            role: role.label().to_string(),
            csrf: Some(csrf.expose().to_string()),
        }),
    )
        .into_response()
}

/// A verifier that no password matches.
///
/// Made at first use by hashing a secret nobody kept, rather than written down
/// here. A hand-written one has to be a valid argon2id string, or the check against
/// it fails at once, and a check that fails at once is the timing signal this
/// exists to remove: a name that does not exist answered two thousand times faster,
/// which tells anybody probing which names are real. Found by the test.
static ABSENT_VERIFIER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    ariadne_core::hash_password(&ariadne_core::Secret::generate(32))
        .unwrap_or_else(|_| String::from("$argon2id$"))
});

/// End this session.
#[utoipa::path(
    delete,
    path = "/api/session",
    responses(
        (status = 204, description = "The session is over"),
        (status = 401, body = Problem, description = "There was no session to end"),
    ),
)]
async fn log_out(State(state): State<ApiState>, headers: HeaderMap) -> axum::response::Response {
    // Not `writer`: ending your own session is not a configuration change, and a
    // viewer who could not log out would be a viewer who cannot stop being logged
    // in. It still needs the forgery token, because another site must not be able
    // to log somebody out. Found by review.
    let caller = match auth::self_service(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if caller.how != auth::How::Session {
        return Problem::bad_request("this is for a session cookie, and you sent a token")
            .into_response();
    }

    if let Some(id) = auth::session_id(&headers)
        && let Err(error) = state.auth.forget_session(&id)
    {
        return Problem::storage("The session could not be ended", error).into_response();
    }
    // The cookie goes as well, or the browser keeps sending one that is dead.
    (
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            format!(
                "{}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0",
                auth::COOKIE
            ),
        )],
    )
        .into_response()
}

/// What a range query asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct Range {
    /// From this moment, in milliseconds since the Unix epoch.
    pub from: Option<i64>,
    /// To this moment. The default is now.
    pub to: Option<i64>,
    /// One client's address, or every client.
    pub client: Option<String>,
    /// How many rows at most, newest first.
    pub limit: Option<usize>,
}

/// One row of the query log, as the API answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Query {
    pub at: i64,
    /// Absent when `store_clients` was off when the row was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Absent when `store_names` was off when the row was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub qtype: u16,
    pub rcode: u16,
    pub answers: u32,
    pub elapsed_us: u64,
    /// `cache`, `forwarded`, `local` or `blocked`.
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Queries {
    pub rows: Vec<Query>,
    /// How many rows were dropped inside the interval asked for.
    ///
    /// Not zero means the answer is incomplete, and by how much. A log with gaps
    /// and no way to know is worse than one that says how many rows it lost.
    pub dropped_in_range: u64,
}

/// The most rows one question answers with.
///
/// A month of a busy server is millions of rows, and a caller asking for all of
/// them asks this server to read them into memory. A page at a time, with the
/// caller moving `to` to one millisecond before the oldest row it has: rows are
/// ordered by time and then by their own identifier, so a `to` on the same
/// millisecond as a row shows that row twice (`11-query-log.md`).
pub const MAX_QUERY_ROWS: usize = 1000;

/// What was asked, and answered, between two moments.
#[utoipa::path(
    get,
    path = "/api/queries",
    params(Range),
    responses(
        (status = 200, body = Queries, description = "The rows, newest first"),
        (status = 400, body = Problem, description = "A range or a client this cannot read"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, description = "The query log is not running"),
    ),
)]
async fn queries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    axum::extract::Query(asked): axum::extract::Query<Range>,
) -> axum::response::Response {
    // Every role reads the log, including `viewer`. That is what `viewer` is for
    // (`10-auth-tokens.md`).
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }

    let Some(store) = state.queries.clone() else {
        return Problem::unavailable(
            "the query log is not running, so there is nothing to read. Its database \
             could not be opened, and the log says why",
        )
        .into_response();
    };

    let to = asked
        .to
        .unwrap_or_else(|| now_seconds().saturating_mul(1000));
    let from = asked.from.unwrap_or(0);
    if from > to {
        return Problem::bad_request(format!("{from} is after {to}, so that range holds nothing"))
            .into_response();
    }
    let client = match asked.client.as_deref().map(str::parse) {
        None => None,
        Some(Ok(address)) => Some(address),
        Some(Err(_)) => {
            return Problem::bad_request("the client has to be an IP address").into_response();
        }
    };
    let limit = asked.limit.unwrap_or(MAX_QUERY_ROWS).min(MAX_QUERY_ROWS);

    // On a blocking thread, and through the read-only connection: a month of
    // history is a slow query and it must not stall ingestion
    // (`08-state-stores.md`).
    let read =
        tokio::task::spawn_blocking(move || store.reader()?.between(from, to, client, limit)).await;

    match read {
        Ok(Ok(answered)) => Json(Queries {
            rows: answered
                .rows
                .into_iter()
                .map(|row| Query {
                    at: row.at,
                    client: row.client.map(|address| address.to_string()),
                    name: row.name,
                    qtype: row.qtype,
                    rcode: row.rcode,
                    answers: row.answers,
                    elapsed_us: row.elapsed_us,
                    source: row.source.label().to_string(),
                    upstream: row.upstream,
                })
                .collect(),
            dropped_in_range: answered.dropped_in_range,
        })
        .into_response(),
        Ok(Err(error)) => {
            Problem::storage("The query log could not be read", error).into_response()
        }
        Err(error) => Problem::storage("The query log could not be read", error).into_response(),
    }
}

/// What a redaction asks for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Redact {
    /// `name` or `client`.
    pub column: String,
    /// Also drop the aggregates built from that column. Clearing the rows and
    /// leaving the top list would leave the value readable in the list, which is not
    /// what somebody asking for it to be gone means (`13-stats.md`).
    #[serde(default)]
    pub purge: bool,
}

/// What a redaction did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Redacted {
    pub column: String,
    /// How many rows changed.
    pub rows: usize,
    /// What is left that carries the value, which is zero unless something was
    /// written while this ran.
    pub still_carried: u64,
}

/// Clear a column in the rows already written.
///
/// Turning a privacy setting off stops new rows carrying a value
/// (`12-privacy-levels.md`). This is what an operator asks for when the old rows
/// have to go as well, and it is written down in the query log's own record of
/// redactions, because clearing a column is a thing somebody did.
#[utoipa::path(
    post,
    path = "/api/queries/redact",
    request_body = Redact,
    responses(
        (status = 200, body = Redacted, description = "The column is clear"),
        (status = 400, body = Problem, description = "A column this build does not know"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, description = "A role that may not change anything"),
        (status = 503, body = Problem, description = "The query log is not running"),
    ),
)]
async fn redact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(asked): Json<Redact>,
) -> axum::response::Response {
    // A change to what is stored, so it needs a role that changes things. Not the
    // administrator role: removing data is what an operator does with the log they
    // are responsible for.
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let Some(column) = state::telemetry::Column::from_label(&asked.column) else {
        return Problem::bad_request(format!(
            "{:?} is not a column this server can clear. It is name or client",
            asked.column
        ))
        .into_response();
    };
    let (Some(log), Some(store)) = (state.query_log.clone(), state.queries.clone()) else {
        return Problem::unavailable("the query log is not running, so there is nothing to clear")
            .into_response();
    };

    let who = caller.name.clone();
    let purge = asked.purge;
    let at = now_seconds().saturating_mul(1000);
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
                by = %caller.name,
                column = column.label(),
                rows,
                purge,
                "cleared a column in the query log"
            );
            Json(Redacted {
                column: column.label().to_string(),
                rows,
                still_carried,
            })
            .into_response()
        }
        Ok(Err(error)) => {
            Problem::storage("The column could not be cleared", error).into_response()
        }
        Err(error) => Problem::storage("The column could not be cleared", error).into_response(),
    }
}

/// One hour of the aggregates.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Hour {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub failed: u64,
    /// How long an answer took, in microseconds, at the middle and the tail. Not an
    /// average: a small number of very slow answers is what a person notices, and it
    /// barely moves a mean.
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
}

/// What a range of hours asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct Hours {
    /// From this moment, in milliseconds since the Unix epoch.
    pub from: Option<i64>,
    /// To this moment. The default is now.
    pub to: Option<i64>,
}

/// What a top list asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct TopOf {
    /// `domains` or `clients`.
    pub kind: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// How many at most. A hundred by default.
    pub limit: Option<usize>,
}

/// One name or client in a top list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Rank {
    /// The name or the address, or `other` for everything the list left out. That
    /// row is what makes the totals add up.
    pub key: String,
    pub queries: u64,
    pub blocked: u64,
}

/// The most a top list answers with.
pub const MAX_RANKED: usize = 1000;

/// What happened, hour by hour.
///
/// From the buckets and never from the rows, which is what lets a question about a
/// year be answered after the rows were pruned (`13-stats.md`).
#[utoipa::path(
    get,
    path = "/api/stats/hourly",
    params(Hours),
    responses(
        (status = 200, body = Vec<Hour>, description = "The hours, oldest first"),
        (status = 400, body = Problem, description = "A range this cannot read"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, description = "The query log is not running"),
    ),
)]
async fn hourly(
    State(state): State<ApiState>,
    headers: HeaderMap,
    axum::extract::Query(asked): axum::extract::Query<Hours>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };

    let read = tokio::task::spawn_blocking(move || store.reader()?.hourly(from, to)).await;
    match read {
        Ok(Ok(hours)) => Json(
            hours
                .into_iter()
                .map(|hour| Hour {
                    hour: hour.hour,
                    queries: hour.queries,
                    blocked: hour.blocked,
                    cached: hour.cached,
                    failed: hour.failed,
                    p50_us: hour.p50_us,
                    p95_us: hour.p95_us,
                    p99_us: hour.p99_us,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Ok(Err(error)) => Problem::storage("The buckets could not be read", error).into_response(),
        Err(error) => Problem::storage("The buckets could not be read", error).into_response(),
    }
}

/// The busiest names or clients across a range.
#[utoipa::path(
    get,
    path = "/api/stats/top",
    params(TopOf),
    responses(
        (status = 200, body = Vec<Rank>, description = "The busiest first"),
        (status = 400, body = Problem, description = "A kind or a range this cannot read"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, description = "The query log is not running"),
    ),
)]
async fn top(
    State(state): State<ApiState>,
    headers: HeaderMap,
    axum::extract::Query(asked): axum::extract::Query<TopOf>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };

    let kind = asked.kind.as_deref().unwrap_or("domains");
    let Some(which) = state::telemetry::Top::from_label(kind) else {
        return Problem::bad_request(format!(
            "{kind:?} is not a list this server keeps. It is domains or clients"
        ))
        .into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };
    let limit = asked.limit.unwrap_or(100).min(MAX_RANKED);

    let read =
        tokio::task::spawn_blocking(move || store.reader()?.top(which, from, to, limit)).await;
    match read {
        Ok(Ok(ranked)) => Json(
            ranked
                .into_iter()
                .map(|ranked| Rank {
                    key: ranked.key,
                    queries: ranked.queries,
                    blocked: ranked.blocked,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Ok(Err(error)) => Problem::storage("The top list could not be read", error).into_response(),
        Err(error) => Problem::storage("The top list could not be read", error).into_response(),
    }
}

/// The range a stats question asks about, checked.
fn window(from: Option<i64>, to: Option<i64>) -> Result<(i64, i64), Problem> {
    let to = to.unwrap_or_else(|| now_seconds().saturating_mul(1000));
    let from = from.unwrap_or(0);
    if from > to {
        return Err(Problem::bad_request(format!(
            "{from} is after {to}, so that range holds nothing"
        )));
    }
    Ok((from, to))
}

/// The one answer when there is no query log to aggregate.
fn no_stats() -> Problem {
    Problem::unavailable(
        "the query log is not running, so there is nothing to aggregate. Its database \
         could not be opened, and the log says why",
    )
}

/// What a password change is asked for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct NewPassword {
    pub password: String,
    /// The password being replaced. Required when you are changing your own, and
    /// ignored when an administrator is setting somebody else's.
    pub current: Option<String>,
}

/// Set a password: your own, or anybody's if you are an administrator.
///
/// This is what makes a second user able to log in at all. Without it, only the
/// name the setup token created has a credential, and every identity an
/// administrator adds is a name nobody can use.
#[utoipa::path(
    put,
    path = "/api/users/{user}/password",
    params(("user" = String, Path, description = "Whose password")),
    request_body = NewPassword,
    responses(
        (status = 204, description = "The password is changed and that user's sessions are over"),
        (status = 401, body = Problem, description = "No credentials, or the current password is wrong"),
        (status = 403, body = Problem, description = "Somebody else's password, without the role for it"),
        (status = 404, body = Problem, description = "Nobody of that name is in users.toml"),
        (status = 422, body = Problem, description = "A password too short to be one"),
    ),
)]
async fn set_password(
    State(state): State<ApiState>,
    Path(user): Path<String>,
    headers: HeaderMap,
    Json(asked): Json<NewPassword>,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let own = user == caller.name;
    if !own && !caller.role.may_manage_users() {
        return Problem::forbidden(format!(
            "{} is a {} and setting somebody else's password needs {}",
            caller.name,
            caller.role.label(),
            config::Role::Admin.label()
        ))
        .into_response();
    }
    // Only somebody the running configuration names. A verifier for a name that
    // does not exist is a credential waiting for that name to be created.
    if state.live.snapshot().users.get(&user).is_none() {
        return Problem::not_found(format!("{user} is not in users.toml")).into_response();
    }
    if asked.password.len() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // Guessing the current password is guessing a password, so an attempt is counted
    // whether it succeeds or not.
    if own && let Err(problem) = state.attempts.allow(&caller.name) {
        return problem.into_response();
    }

    let auth = std::sync::Arc::clone(&state.auth);
    let live = std::sync::Arc::clone(&state.live);
    let secret = ariadne_core::Secret::new(asked.password);
    let current = asked.current.map(ariadne_core::Secret::new);
    let target = user.clone();
    let now = now_seconds();
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // Changing your own password needs the one being replaced, always. Otherwise a
        // borrowed session, or a token somebody left in a script, is enough to lock
        // its owner out of their own account.
        //
        // A name with no credential cannot reach this: nothing can authenticate as
        // it, so its first password is an administrator's to set. Treating "no
        // credential" as nothing to prove let a request in flight while the name was
        // removed write a credential for a name that had left. Found by review.
        if own {
            let Some((verifier, _)) = auth.credential(&target)? else {
                return Ok(false);
            };
            let Some(current) = current else {
                return Ok(false);
            };
            if !ariadne_core::verify_password(&current, &verifier).unwrap_or(false) {
                return Ok(false);
            }
        }

        let verifier = match ariadne_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };

        // The name again, as late as possible, because the hash above takes about a
        // tenth of a second and a change can land inside it.
        if live.snapshot().users.get(&target).is_none() {
            return Ok(false);
        }
        auth.put_credential(&target, &verifier, None, now)?;
        // And the sessions opened with the old password end, because a password
        // changed after a leak has to take them with it.
        auth.forget_sessions_of(&target)?;

        // One window is left, between the check above and the write, so the rule is
        // applied again: a credential written for a name that has left is taken back
        // before anybody can use it. Found by review.
        if live.snapshot().users.get(&target).is_none() {
            auth.forget_credential(&target)?;
            return Ok(false);
        }
        Ok(true)
    })
    .await;

    match changed {
        Ok(Ok(true)) => {
            tracing::info!(by = %caller.name, user = %user, "a password was set");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(false)) => {
            state.attempts.failed(&caller.name);
            Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "That is not the password being replaced",
                "changing your own password needs the current one",
            )
            .into_response()
        }
        Ok(Err(refusal)) => refusal.into_problem().into_response(),
        Err(error) => Problem::storage("The password could not be changed", error).into_response(),
    }
}

/// A token, as the list shows it. Never the token itself.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenRow {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub user: String,
    pub created_at: i64,
}

/// What a new token is asked for.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct NewToken {
    /// What it is for, in your words. Shown in the list, so that revoking the
    /// right one does not need a guess.
    pub label: Option<String>,
}

/// A new token, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Created {
    pub id: String,
    /// The only copy that will ever exist. It is not stored and cannot be read
    /// again.
    pub token: String,
}

/// The tokens that act for you.
#[utoipa::path(
    get,
    path = "/api/tokens",
    responses(
        (status = 200, body = Vec<TokenRow>, description = "Your tokens, newest first"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
    ),
)]
async fn list_tokens(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let caller = match auth::reader(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    match state.auth.tokens() {
        Ok(tokens) => {
            // Yours, unless you are an administrator. A token is a credential, so
            // the list of somebody else's is not an operator's business.
            let rows: Vec<TokenRow> = tokens
                .into_iter()
                .filter(|token| token.kind == state::TokenKind::Api)
                .filter(|token| {
                    caller.role.may_manage_users()
                        || token.user.as_deref() == Some(caller.name.as_str())
                })
                .map(|token| TokenRow {
                    id: token.id,
                    label: token.label,
                    user: token.user.unwrap_or_default(),
                    created_at: token.created_at,
                })
                .collect();
            Json(rows).into_response()
        }
        Err(error) => Problem::storage("The tokens could not be read", error).into_response(),
    }
}

/// Make a token that acts for you.
#[utoipa::path(
    post,
    path = "/api/tokens",
    request_body = NewToken,
    responses(
        (status = 200, body = Created, description = "The token, shown this once only"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, description = "A role that may not change anything"),
    ),
)]
async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<NewToken>>,
) -> axum::response::Response {
    // A token that acts as you can do no more than you can, so making one is
    // self-service rather than a configuration change. A viewer's token reads.
    let caller = match auth::self_service(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let label = body.and_then(|Json(asked)| asked.label);

    // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
    // is 32 random bytes, so guessing it is not the threat, and a slow hash would
    // cost every request that presents it.
    let (presented, whole) = ariadne_core::Presented::generate();
    let token = state::Token {
        id: presented.id.clone(),
        verifier: ariadne_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label,
        user: Some(caller.name.clone()),
        created_at: now_seconds(),
        // Deliberately none. A token that expires breaks an automation at a moment
        // nobody chose, so rotation is an operator's decision (`10-auth-tokens.md`).
        expires_at: None,
        spent_at: None,
    };
    if let Err(error) = state.auth.put_token(&token) {
        return Problem::storage("The token could not be written", error).into_response();
    }

    tracing::info!(user = %caller.name, id = %presented.id, "an API token was created");
    Json(Created {
        id: presented.id,
        token: whole.expose().to_string(),
    })
    .into_response()
}

/// Revoke a token.
#[utoipa::path(
    delete,
    path = "/api/tokens/{token}",
    params(("token" = String, Path, description = "The token's identifier, not the token")),
    responses(
        (status = 204, description = "It is gone"),
        (status = 401, body = Problem, description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, description = "Somebody else's token"),
        (status = 404, body = Problem, description = "There is no such token"),
    ),
)]
async fn revoke_token(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    // Self-service, with the ownership check below. Revoking your own token is not
    // a configuration change, and somebody else's is refused whatever the role
    // says, unless it is an administrator.
    let caller = match auth::self_service(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let token = match state.auth.token(&id) {
        Ok(Some(token)) => token,
        Ok(None) => return Problem::not_found("there is no such token").into_response(),
        Err(error) => {
            return Problem::storage("The token could not be read", error).into_response();
        }
    };
    if token.kind != state::TokenKind::Api {
        return Problem::not_found("there is no such token").into_response();
    }
    // Yours, or anybody's if you are an administrator.
    if !caller.role.may_manage_users() && token.user.as_deref() != Some(caller.name.as_str()) {
        return Problem::forbidden("that token is somebody else's").into_response();
    }

    match state.auth.forget_token(&id) {
        Ok(_) => {
            tracing::info!(user = %caller.name, %id, "an API token was revoked");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => Problem::storage("The token could not be revoked", error).into_response(),
    }
}

/// A place in the queue for the password hash, or nothing.
///
/// The hash itself is limited to a few at once, and waiting for a turn is bounded by
/// **time** rather than by a queue length: a flood of logins otherwise leaves
/// thousands of requests waiting, each holding its body in memory. Found by review.
async fn waiting_to_hash(state: &ApiState) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(HASHING_WAIT, state.hashing.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

/// How long a request waits for its turn at the password hash.
const HASHING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The one answer when too many people are logging in at once.
fn busy_hashing() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too-busy",
        "Too many passwords are being checked at once",
        "this server checks a few passwords at a time on purpose, because the check is \
         deliberately slow. Try again in a moment",
    )
}

/// The one answer every failed redemption gives.
fn refuse_setup() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know that token",
        "the setup token is the one in the state root, it works once, and it lasts \
         a day (ADR-008)",
    )
}

/// One revision, as the history shows it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Revision {
    pub revision: u64,
    /// The command that asked for it. This is what a client looks for when a
    /// change timed out and it has no key to retry with (`09-http-api.md`).
    pub command: String,
    /// What the change was, in words.
    pub summary: String,
    /// Where it came from: `api`, `filesystem`, `cluster` or `dynamic-update`.
    pub origin: String,
    /// Who or what inside that origin, when the origin has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub state: String,
    /// Why it was refused, when it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    pub at: i64,
}

/// The generation history, newest first.
#[utoipa::path(
    get,
    path = "/api/revisions",
    responses((status = 200, body = Vec<Revision>, description = "What has been applied")),
)]
async fn revisions(State(state): State<ApiState>, headers: HeaderMap) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    // On a blocking thread, because SQLite is synchronous and a transaction must
    // never span an `await` (`08-state-stores.md`).
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || config.audit(0, 200)).await;

    match read {
        Ok(Ok(rows)) => {
            let history: Vec<Revision> = rows
                .into_iter()
                .map(|row| Revision {
                    revision: row.revision,
                    command: row.id.to_string(),
                    summary: row.summary,
                    origin: row.origin.label().to_string(),
                    actor: row.origin.actor().map(ToString::to_string),
                    state: row.state.label().to_string(),
                    problem: row.problem,
                    at: row.received_at,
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
            error.to_string(),
        )
        .into_response(),
    }
}

/// Put an older revision's content back, as a new revision.
#[utoipa::path(
    post,
    path = "/api/revisions/{revision}/rollback",
    params(("revision" = u64, Path, description = "The revision whose content to restore")),
    responses(
        (status = 200, description = "Applied, with the new revision it became"),
        (status = 409, body = Problem, description = "A revision that has moved, or a change already refused"),
        (status = 422, body = Problem, description = "There is no such revision to restore"),
        (status = 503, body = Problem, description = "Not settled inside the write timeout, and the outcome is unknown"),
    ),
)]
async fn rollback(
    State(state): State<ApiState>,
    Path(revision): Path<u64>,
    headers: HeaderMap,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    // A rollback restores every file in that revision, `users.toml` included. So it
    // takes the role for the strongest thing it can change, which is who exists.
    //
    // The first version of this compared the two revisions and asked for the
    // stronger role only when they differed in who exists. Review was right that the
    // comparison happens outside the write path's lock: an administrator changing
    // `users.toml` between the comparison and the command turns an allowed rollback
    // into one that changes users. An operator who wants a setting back applies the
    // setting.
    if let Err(problem) = caller.may_manage_users() {
        return problem.into_response();
    }

    apply(
        &state,
        &headers,
        Payload::Rollback { to: revision },
        &caller,
    )
    .await
}

/// What a change answers with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Applied {
    /// The revision the change became.
    pub revision: u64,
    /// The identifier it was recorded under, so a client can ask about it.
    pub command: String,
    /// What the rows already written still carry, when this change turned a privacy
    /// setting off.
    ///
    /// Turning `store_names` off stops new rows carrying the name. It does not erase
    /// the ones already there, and saying nothing would leave an operator believing
    /// it did (`12-privacy-levels.md`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub still_stored: Vec<StillStored>,
}

/// A value the log still holds after the setting that writes it was turned off.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StillStored {
    /// `name` or `client`.
    pub column: String,
    /// How many rows carry it, or absent when the count could not be read. Absent
    /// is not zero: a column nobody could count is still a column with something in
    /// it. Found by review.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// What to call to clear them. Keeping them is the default, and this is the
    /// other choice.
    pub clear_with: String,
}

/// Turn a JSON body into one `Set` per setting it names, and apply them together.
///
/// A batch, so several settings become one revision: a client that changes two
/// things asked for one change, and half of it applying is a state nobody asked
/// for.
async fn patch_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: &str,
    body: &str,
    caller: &auth::Caller,
    turned_off: Vec<state::telemetry::Column>,
) -> axum::response::Response {
    let asked: serde_json::Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(error) => return Problem::bad_request(error.to_string()).into_response(),
    };
    let Some(object) = asked.as_object() else {
        return Problem::bad_request("the body has to be a JSON object of settings")
            .into_response();
    };
    if object.is_empty() {
        return Problem::bad_request("the body names no settings, so there is nothing to change")
            .into_response();
    }

    let mut members = Vec::with_capacity(object.len());
    for (setting, value) in object {
        // JSON in, TOML out. They spell a number and a string the same way and a
        // list the same way, which is what makes this honest for the settings
        // these files hold. A value neither can express is refused rather than
        // guessed at.
        let Some(toml) = json_as_toml(value) else {
            return Problem::bad_request(format!(
                "{setting} was sent as something a configuration file cannot hold"
            ))
            .into_response();
        };
        members.push(Payload::Set {
            path: PathBuf::from(file),
            setting: setting.clone(),
            value: toml,
        });
    }

    let payload = if members.len() == 1 {
        members.remove(0)
    } else {
        Payload::Batch(members)
    };
    apply_and_say(state, headers, payload, caller, turned_off).await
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

/// Submit one payload as a command, and answer the way HTTP spells the outcome.
async fn apply(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
) -> axum::response::Response {
    apply_and_say(state, headers, payload, caller, Vec::new()).await
}

/// The same, with something extra to say in the answer.
async fn apply_and_say(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
    turned_off: Vec<state::telemetry::Column>,
) -> axum::response::Response {
    let against = match revision_from(headers) {
        Ok(revision) => revision,
        Err(problem) => return problem.into_response(),
    };

    // The client's key, or one derived from what is being applied. A client that
    // retries after a timeout gets the first attempt's answer, and the header is
    // how it asks for that (`04-command-write-path.md`).
    //
    // A key is hashed **with** the change rather than used as the identifier, so
    // one key cannot answer for two different changes. Without a key, the
    // identifier carries the revision that is running: A, then B, then A again is
    // three changes, and a bare retry of A is one. Deriving it from revision zero
    // instead made the third one look like a repeat of the first, and it silently
    // did not happen. Both found by review.
    let id = match headers.get("idempotency-key").map(|value| value.to_str()) {
        Some(Ok(key)) if key.trim().is_empty() => {
            return Problem::bad_request("the idempotency key is empty").into_response();
        }
        // The caller is part of the key, so two people using one key by chance are
        // two commands rather than one answered for the other. Found by review.
        Some(Ok(key)) => {
            config::command_id_for_key("api", &format!("{}:{key}", caller.name), &payload)
        }
        Some(Err(_)) => {
            return Problem::bad_request("the idempotency key is not text").into_response();
        }
        None => config::command_id("api", &payload, against.unwrap_or(state.live.revision())),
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
        return Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "too-many-changes",
            "Too many changes are waiting",
            format!(
                "{} changes are already waiting for the write path. Try again in a \
                 moment",
                crate::WRITING_AT_ONCE
            ),
        )
        .into_response();
    };

    let config = std::sync::Arc::clone(&state.config);
    let now = now_seconds();
    let id_for_answer = command.id.to_string();
    let writing = tokio::task::spawn_blocking(move || {
        let _place = place;
        config.submit(command, now)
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
    let submitted = match tokio::time::timeout(WRITE_TIMEOUT, writing).await {
        Ok(submitted) => submitted,
        Err(_) => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "still-writing",
                "The change has not settled",
                format!(
                    "the write path has held this for {} seconds, so this change \
                     is neither applied nor refused yet. It is command {name}. \
                     Send it again with the same Idempotency-Key to get its \
                     outcome, or read /api/revisions and look for that \
                     identifier",
                    WRITE_TIMEOUT.as_secs(),
                    name = id_for_answer,
                ),
            )
            .into_response();
        }
    };

    match submitted {
        Ok(Ok(applied)) => (
            StatusCode::OK,
            Json(Applied {
                revision: applied.revision,
                command: applied.id.to_string(),
                // After the change, so a row written between the request and the
                // change is counted.
                still_stored: still_carried(state, turned_off).await,
            }),
        )
            .into_response(),
        // Already applied is the answer the first attempt got, which is what a
        // retry is asking for.
        Ok(Err(CommandError::AlreadyApplied(applied))) => (
            StatusCode::OK,
            Json(Applied {
                revision: applied.revision,
                command: applied.id.to_string(),
                // A retry is answered with what the first attempt got, and what the
                // log still carries is a fact about now rather than about then.
                still_stored: Vec::new(),
            }),
        )
            .into_response(),
        Ok(Err(error)) => Problem::from(&error).into_response(),
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            error.to_string(),
        )
        .into_response(),
    }
}

/// The revision a change was written against, from `If-Match`.
///
/// An entity tag holding the revision, which is how HTTP spells "the version I
/// read". A client that means to overwrite omits the header, which is the same
/// choice the write path offers.
fn revision_from(headers: &HeaderMap) -> Result<Option<u64>, Problem> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_| Problem::bad_request("If-Match is not text"))?;
    let trimmed = text.trim().trim_matches('"');
    if trimmed == "*" {
        // "any current version", which is what no header means here.
        return Ok(None);
    }
    trimmed.parse().map(Some).map_err(|_| {
        Problem::bad_request(format!(
            "If-Match has to be the revision you read, as an entity tag. \
             {text:?} is not a revision"
        ))
    })
}

fn now_seconds() -> i64 {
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
        health,
        openapi,
        read_server,
        patch_server,
        replace_server,
        read_node,
        patch_node,
        replace_node,
        read_users,
        patch_users,
        revisions,
        rollback,
        setup,
        log_in,
        log_out,
        list_tokens,
        create_token,
        revoke_token,
        set_password,
        queries,
        redact,
        hourly,
        top,
    ),
    components(schemas(
        Health,
        Failure,
        Revision,
        Applied,
        Problem,
        Setup,
        Identity,
        Login,
        TokenRow,
        NewToken,
        Created,
        NewPassword,
    )),
    info(
        title = "Ariadne",
        version = CONTRACT_VERSION,
        description = "The management API. Every change is a command and every read is what the server is running.",
    )
)]
pub struct ApiDoc;

/// The number a client checks to know what shape it is talking to.
///
/// The path carries no version (ADR-020), so this field is the whole
/// discriminator. It goes up on a change that breaks a client, and never for a
/// release that does not. The crate version cannot do this job: it moves for every
/// release and it does not move during development, so a client watching it learns
/// both too much and nothing. Review was right that the first version of ADR-020
/// promised a discriminator the default did not give.
pub const CONTRACT_VERSION: &str = "1";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    fn served() -> (
        tempfile::TempDir,
        Router,
        std::sync::Arc<config::ConfigManager>,
    ) {
        let (dir, state, manager, _) = crate::testing::served();
        (dir, crate::router(state), manager)
    }

    /// Wait until the query log holds this many rows.
    ///
    /// The writer batches, so a test that records rows and reads them at once reads
    /// none. This is the same wait a dashboard would see.
    async fn wait_for_rows(router: &Router, want: usize) {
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
    /// Every route but `/health`, `/openapi.json` and `/setup` needs credentials
    /// (`10-auth-tokens.md`), so the default here is to have them. The tests that
    /// are about not having them build their own request.
    fn signed() -> axum::http::request::Builder {
        Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
    }

    /// The status and the body of one request.
    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn patch(body: &str) -> Request<Body> {
        signed()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn get(path: &str) -> Request<Body> {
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

    /// The mount is `/api`, and the old versioned prefix is gone rather than
    /// answering both ways. A move that leaves the old paths working leaves two
    /// interfaces, which is the thing ADR-020 decided against.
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
    /// one (ADR-020). A client with no discriminator anywhere cannot tell what it is
    /// talking to.
    #[tokio::test]
    async fn the_schema_says_which_contract_it_is() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["info"]["version"], CONTRACT_VERSION);
    }

    /// A read answers from the snapshot, which is what the server is running.
    #[tokio::test]
    async fn a_read_answers_what_is_running() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);

        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["live"], true);
        assert_eq!(health["revision"], 1);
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
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        let running = manager.generations().current().unwrap().unwrap();

        let request = signed()
            .method("PATCH")
            .uri("/api/server")
            .header("if-match", "\"1\"")
            .body(Body::from(r#"{"max_retries":5}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::CONFLICT);
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["current_revision"], running);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(running),
            "the conflicting change was applied"
        );
    }

    /// A repeated idempotency key applies once, and the second answer is the
    /// first. That is what a client retrying after a timeout is asking for.
    #[tokio::test]
    async fn a_repeated_idempotency_key_applies_once() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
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
    async fn without_a_key_the_same_change_twice_is_two_changes() {
        let (_dir, router, manager) = served();
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        call(&router, patch(r#"{"max_retries":4}"#)).await;

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 3);
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 4"), "{text}");
    }

    /// With `If-Match`, a retry of a change that was applied gets the first
    /// attempt's answer rather than a second application. The revision is in the
    /// derived identifier, so the two attempts are one command. That is the
    /// protection a client gets without choosing a key.
    #[tokio::test]
    async fn with_if_match_a_retry_cannot_apply_twice() {
        let (_dir, router, manager) = served();
        let against = || {
            signed()
                .method("PATCH")
                .uri("/api/server")
                .header("if-match", "\"1\"")
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap()
        };

        let (first, first_body) = call(&router, against()).await;
        let (second, second_body) = call(&router, against()).await;

        assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
        assert_eq!(first_body, second_body, "the retry got a different answer");
        assert_eq!(manager.generations().current().unwrap(), Some(2));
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
        let (_dir, router, _) = served();
        for path in ["/api/server", "/api/node", "/api/health"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(
                response.headers().get("etag").unwrap(),
                "\"1\"",
                "{path} answered without the revision it answered from"
            );
        }

        // And the tag a read gives is a tag a change is accepted against.
        let request = signed()
            .method("PATCH")
            .uri("/api/server")
            .header("if-match", "\"1\"")
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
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

    /// A refusal reaches `/health`, so a monitoring system sees that something
    /// tried to change the configuration and the server would not have it.
    #[tokio::test]
    async fn health_reports_the_last_refusal() {
        let (_dir, router, _) = served();
        let (_, before) = call(&router, get("/api/health")).await;
        assert!(!before.contains("last_failure"), "{before}");

        call(&router, patch(r#"{"max_retries":900}"#)).await;

        let (_, after) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&after).unwrap();
        assert!(
            health["last_failure"]["problem"]
                .as_str()
                .unwrap_or_default()
                .contains("0 to 10"),
            "{after}"
        );
        assert_eq!(health["revision"], 1, "a refusal moved the revision");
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

            for method in ["GET", "HEAD", "PATCH", "PUT", "POST", "DELETE"] {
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

    /// A replay of a change that was refused says it was refused, and carries the
    /// reason. The audit row records the reason and not the status the first
    /// attempt was given, so this is deliberately not that status.
    #[tokio::test]
    async fn a_replay_of_a_refused_change_says_it_was_refused() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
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
            ("GET", "/api/users"),
            ("GET", "/api/revisions"),
            ("GET", "/api/tokens"),
            ("PATCH", "/api/server"),
            ("PUT", "/api/node"),
            ("POST", "/api/tokens"),
            ("POST", "/api/revisions/1/rollback"),
            ("DELETE", "/api/tokens/abc"),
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

    /// A token that does not exist, or one for somebody who is no longer in
    /// `users.toml`, is not a way in. The roles are configuration and the
    /// verifiers are state, so this is where the two halves have to agree.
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
        let (_dir, state, manager, _) = crate::testing::served_as(config::Role::Viewer);
        let router = crate::router(state);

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
        let (_dir, state, manager, _) = crate::testing::served_as(config::Role::Operator);
        let router = crate::router(state);

        let (setting, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(setting, StatusCode::OK, "{body}");

        let request = signed()
            .method("PATCH")
            .uri("/api/users")
            .body(Body::from(r#"{"user.bob.role":"viewer"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // And reading who exists is an administrator's business too: a role is a
        // fact about somebody else.
        assert_eq!(
            call(&router, get("/api/users")).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// An administrator adds somebody, and the file carries the identity and not
    /// anything that proves one.
    #[tokio::test]
    async fn an_administrator_adds_somebody() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PATCH")
            .uri("/api/users")
            .body(Body::from(r#"{"user.bob.role":"viewer"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (_, read) = call(&router, get("/api/users")).await;
        let users: serde_json::Value = serde_json::from_str(&read).unwrap();
        assert_eq!(users["user"]["bob"]["role"], "viewer");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("users.toml")].0,
        )
        .into_owned();
        assert!(text.contains("[user.bob]"), "{text}");
        // Nothing in the file proves an identity (ADR-012).
        for word in ["password", "argon2", "verifier", "$"] {
            assert!(!text.contains(word), "{word} is in users.toml: {text}");
        }
    }

    /// A role the server does not know is refused, so a typo cannot decide what
    /// somebody may do.
    #[tokio::test]
    async fn a_role_that_does_not_exist_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PATCH")
            .uri("/api/users")
            .body(Body::from(r#"{"user.bob.role":"superuser"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["setting"], "user.bob.role");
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
        let router = crate::router(state);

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

        // The identity is configuration and the verifier is state (ADR-012).
        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("users.toml")].0,
        )
        .into_owned();
        assert!(text.contains("[user.alice]"), "{text}");
        assert!(
            !text.contains("argon2"),
            "the verifier is in users.toml: {text}"
        );
        assert!(auth.credential("alice").unwrap().is_some());

        // And the file in the state root goes with the token.
        assert!(
            !crate::setup::path(&dir.path().join("state")).exists(),
            "the setup token file stayed"
        );
    }

    /// A name this server will not carry is refused before the token is spent, so
    /// a typo does not cost the installation its one token.
    #[tokio::test]
    async fn a_name_that_is_refused_does_not_spend_the_token() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::router(state);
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
        let router = crate::router(state);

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
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        let (allowed, body) = call(&router, change(Some(&csrf))).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));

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
        let router = crate::router(state);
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
        let router = crate::router(state);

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
        let text =
            String::from_utf8_lossy(&manager.files_of(1).unwrap()[&PathBuf::from("users.toml")].0)
                .into_owned();
        assert!(!text.contains("intruder"), "{text}");
        assert!(auth.credential("intruder").unwrap().is_none());
    }

    /// A spent token cannot make a second administrator, under any name.
    #[tokio::test]
    async fn a_spent_token_cannot_make_a_second_administrator() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let router = crate::router(state);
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
        let after_alice = manager.generations().current().unwrap().unwrap();

        let (status, body) = call(&router, redeem("mallory")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(after_alice),
            "a spent token wrote another identity"
        );
        let text = String::from_utf8_lossy(
            &manager.files_of(after_alice).unwrap()[&PathBuf::from("users.toml")].0,
        )
        .into_owned();
        assert!(!text.contains("mallory"), "{text}");
    }

    /// An operator cannot roll back at all. A rollback restores every file,
    /// `users.toml` among them, so it takes the role for the strongest thing it can
    /// change. Comparing the two revisions instead would be a check outside the
    /// write path's lock.
    #[tokio::test]
    async fn an_operator_cannot_roll_back() {
        let (_dir, state, manager, _) = crate::testing::served_as(config::Role::Operator);
        let router = crate::router(state);

        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "an operator changes a setting: {body}"
        );
        let after = manager.generations().current().unwrap();

        let back = Request::builder()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::empty())
            .unwrap();
        let (refused, body) = call(&router, back).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("who exists"), "{body}");
        assert_eq!(manager.generations().current().unwrap(), after);

        // An administrator can.
        let (_dir, state, manager, _) = crate::testing::served();
        let router = crate::router(state);
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        let back = signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .body(Body::empty())
            .unwrap();
        let (allowed, body) = call(&router, back).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// The last administrator cannot be demoted, because nothing could add one
    /// back. A hand edit still can, which is the recovery path.
    #[tokio::test]
    async fn the_last_administrator_cannot_be_demoted() {
        let (_dir, router, manager) = served();
        let demote = |body: &str| {
            signed()
                .method("PATCH")
                .uri("/api/users")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        // The test's file names two administrators, so one can step down.
        let (status, body) = call(&router, demote(r#"{"user.keeper.role":"viewer"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let after = manager.generations().current().unwrap();

        // The last one cannot, because nothing could add an administrator back.
        let (status, body) = call(&router, demote(r#"{"user.tester.role":"operator"}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("who can change who exists"), "{body}");
        assert_eq!(manager.generations().current().unwrap(), after);
    }

    /// A session cookie is refused when the secret is wrong, when the session has
    /// ended, and when the forgery token is present and wrong.
    #[tokio::test]
    async fn a_session_is_refused_when_anything_about_it_is_wrong() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let now = now_seconds();
        let (presented, whole) = ariadne_core::Presented::generate();
        auth.put_session(&state::Session {
            id: presented.id.clone(),
            verifier: ariadne_core::hash_token(&presented.secret),
            user: String::from("tester"),
            csrf: String::from("the-right-one"),
            created_at: now,
            expires_at: now + 60,
        })
        .unwrap();
        let router = crate::router(state);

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
        let good = format!("ariadne_session={}", whole.expose());

        // The right cookie and a wrong forgery token.
        let (status, body) = call(&router, with(good.clone(), Some("not-the-right-one"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // The right identifier and a wrong secret.
        let wrong = format!("ariadne_session={}.0011223344", presented.id);
        let (status, body) = call(&router, with(wrong, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        // The right cookie, the right forgery token, and the session is over.
        auth.put_session(&state::Session {
            id: presented.id.clone(),
            verifier: ariadne_core::hash_token(&presented.secret),
            user: String::from("tester"),
            csrf: String::from("the-right-one"),
            created_at: now - 120,
            expires_at: now - 1,
        })
        .unwrap();
        let (status, body) = call(&router, with(good, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// Somebody removed from `users.toml` loses their password and their tokens, so
    /// the same name added again later does not come back with the old password
    /// working.
    #[tokio::test]
    async fn removing_somebody_takes_away_what_proved_them() {
        let (dir, state, manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let live = std::sync::Arc::clone(&state.live);
        let router = crate::router(state);

        // A second identity with a credential and a token of their own.
        let (presented, whole) = ariadne_core::Presented::generate();
        let request = signed()
            .method("PATCH")
            .uri("/api/users")
            .body(Body::from(r#"{"user.bob.role":"operator"}"#))
            .unwrap();
        assert_eq!(call(&router, request).await.0, StatusCode::OK);
        auth.put_credential("bob", "verifier", None, 100).unwrap();
        auth.put_token(&state::Token {
            id: presented.id.clone(),
            verifier: ariadne_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            user: Some(String::from("bob")),
            created_at: 100,
            expires_at: None,
            spent_at: None,
        })
        .unwrap();
        let as_bob = || {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {}", whole.expose()))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::OK);

        // Now bob leaves, by hand, which is what a `users.toml` edit is.
        let without_bob = "[user.keeper]\nrole = \"admin\"\n[user.tester]\nrole = \"admin\"\n";
        std::fs::write(
            dir.path().join("config").join(config::users::FILE),
            without_bob,
        )
        .unwrap();
        let files = manager
            .files_in(&dir.path().join("config"))
            .expect("the config root");
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("bob-leaves").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::ReplaceFile {
                        path: PathBuf::from(config::users::FILE),
                        content: String::from_utf8_lossy(
                            &files[&PathBuf::from(config::users::FILE)].0,
                        )
                        .into_owned(),
                    },
                },
                300,
            )
            .unwrap();
        assert!(live.snapshot().users.get("bob").is_none());

        // The role is gone, so the token is refused already.
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);

        // And what proved bob goes with the identity, which is what stops the old
        // password from working when the name is reused. This is the rule the commit
        // hook calls after every change.
        let forgotten = crate::setup::follow_identities(
            &dir.path().join("state"),
            &auth,
            &live.snapshot().users,
            400,
        );
        assert_eq!(forgotten, vec![String::from("bob")]);
        assert!(auth.credential("bob").unwrap().is_none());
        assert!(
            auth.token(&presented.id).unwrap().is_none(),
            "the token outlived the credential"
        );
    }

    /// A second user can be given a password and then log in, which is what makes an
    /// identity an account. Changing your own needs the one being replaced, and it
    /// ends the sessions opened with it.
    #[tokio::test]
    async fn a_password_makes_an_identity_into_an_account() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::router(state);

        let add = signed()
            .method("PATCH")
            .uri("/api/users")
            .body(Body::from(r#"{"user.bob.role":"operator"}"#))
            .unwrap();
        assert_eq!(call(&router, add).await.0, StatusCode::OK);

        // An administrator sets it, without knowing a current password there is not.
        let set = |user: &str, body: serde_json::Value| {
            signed()
                .method("PUT")
                .uri(format!("/api/users/{user}/password"))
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

        // Nobody who is not in `users.toml` gets one.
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
        auth.put_credential(
            "tester",
            &ariadne_core::hash_password(&ariadne_core::Secret::new("the first passphrase"))
                .unwrap(),
            None,
            100,
        )
        .unwrap();
        let router = crate::router(state);

        let change = |body: serde_json::Value| {
            signed()
                .method("PUT")
                .uri("/api/users/tester/password")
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
        let (_dir, state, _manager, _) = crate::testing::served_as(config::Role::Viewer);
        let auth = std::sync::Arc::clone(&state.auth);

        // A session for the viewer, which is what logging out ends.
        let now = now_seconds();
        let (presented, whole) = ariadne_core::Presented::generate();
        auth.put_session(&state::Session {
            id: presented.id.clone(),
            verifier: ariadne_core::hash_token(&presented.secret),
            user: String::from("tester"),
            csrf: String::from("the-forgery-token"),
            created_at: now,
            expires_at: now + 600,
        })
        .unwrap();
        let router = crate::router(state);

        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", format!("ariadne_session={}", whole.expose()))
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
        assert_eq!(answered["dropped_in_range"], 0);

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

    /// A viewer reads the log, and a stranger does not.
    #[tokio::test]
    async fn the_query_log_needs_credentials_and_any_role() {
        let (_dir, state, _manager, _) = crate::testing::served_as(config::Role::Viewer);
        let router = crate::router(state);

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
        let router = crate::router(state);

        let (status, body) = call(&router, get("/api/queries")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    /// Turning a privacy setting off says how many rows still carry the value, and
    /// how to clear them. The setting alone does not erase the past.
    #[tokio::test]
    async fn turning_a_setting_off_says_what_is_still_there() {
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Admin);
        let router = crate::router(state);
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
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Admin);
        let router = crate::router(state);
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
        drop(writer);
    }

    /// An operator clears a column, because the log is theirs to manage. The client
    /// column is cleared the same way as the name.
    #[tokio::test]
    async fn an_operator_can_clear_the_client_column() {
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Operator);
        let router = crate::router(state);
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
        // The name is a separate decision and it is still there.
        assert!(rows.iter().all(|row| row["name"].is_string()), "{body}");
        drop(writer);
    }

    /// Keeping is the default: turning a setting off says what is still there and
    /// changes nothing about the rows.
    #[tokio::test]
    async fn keeping_is_what_happens_without_a_redaction() {
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Admin);
        let router = crate::router(state);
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

    /// A column this build does not know is refused, and a viewer cannot clear
    /// anything.
    #[tokio::test]
    async fn a_redaction_is_checked_and_needs_a_role_that_writes() {
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Admin);
        let router = crate::router(state);

        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"qtype"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        drop(writer);

        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Viewer);
        let router = crate::router(state);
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

    /// The stats endpoints answer from the buckets, and a range that holds nothing
    /// or a list nobody keeps is refused.
    #[tokio::test]
    async fn the_stats_answer_from_the_buckets() {
        let (_dir, state, _manager, _, writer) =
            crate::testing::served_with_writer(config::Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::router(state);
        wait_for_rows(&router, 2).await;

        // The folding is on a five-minute timer, and a test asks for it now. A pass
        // that finds nothing is not a failure: the writer's own first pass may have
        // folded these rows already.
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let (status, body) = call(&router, get("/api/stats/hourly")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hours = hours.as_array().expect("hours");
        assert_eq!(hours.len(), 1, "{body}");
        assert_eq!(hours[0]["queries"], 2);
        assert_eq!(hours[0]["blocked"], 0);

        let (status, body) = call(&router, get("/api/stats/top?kind=domains")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let ranked: serde_json::Value = serde_json::from_str(&body).unwrap();
        let ranked = ranked.as_array().expect("a list");
        assert_eq!(ranked.len(), 2, "{body}");
        assert_eq!(
            ranked
                .iter()
                .map(|rank| rank["queries"].as_u64().unwrap_or(0))
                .sum::<u64>(),
            2
        );

        let (status, body) = call(&router, get("/api/stats/top?kind=nothing")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = call(&router, get("/api/stats/hourly?from=2000&to=1000")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        drop(writer);
    }

    /// A viewer reads the stats, a stranger does not, and a server with no query log
    /// says so rather than answering an empty list.
    #[tokio::test]
    async fn the_stats_need_credentials_and_a_log() {
        let (_dir, state, _manager, _) = crate::testing::served_as(config::Role::Viewer);
        let router = crate::router(state);
        for path in ["/api/stats/hourly", "/api/stats/top"] {
            assert_eq!(call(&router, get(path)).await.0, StatusCode::OK, "{path}");
            let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(
                call(&router, bare).await.0,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }

        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.queries = None;
        let router = crate::router(state);
        assert_eq!(
            call(&router, get("/api/stats/hourly")).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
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
}
