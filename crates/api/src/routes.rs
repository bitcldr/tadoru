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
use crate::{ApiState, WRITE_TIMEOUT};

/// Every route under `/api/v1`.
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
}

/// What the paths are, for the test that asserts the schema covers them.
pub const PATHS: &[&str] = &[
    "/api/v1/health",
    "/api/v1/openapi.json",
    "/api/v1/server",
    "/api/v1/node",
    "/api/v1/revisions",
    "/api/v1/revisions/{revision}/rollback",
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
    path = "/api/v1/health",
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
    path = "/api/v1/openapi.json",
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
    path = "/api/v1/server",
    responses((status = 200, description = "The resolver settings that are running")),
)]
async fn read_server(State(state): State<ApiState>) -> axum::response::Response {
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
    path = "/api/v1/node",
    responses((status = 200, description = "The node settings that are running")),
)]
async fn read_node(State(state): State<ApiState>) -> axum::response::Response {
    let snapshot = state.live.snapshot();
    tagged(
        snapshot.revision,
        Json(config::raw::Node::from(&snapshot.node)),
    )
}

/// Change the settings this names, and leave the rest of the file alone.
#[utoipa::path(
    patch,
    path = "/api/v1/server",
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
    patch_file(&state, &headers, config::server::FILE, &body).await
}

#[utoipa::path(
    patch,
    path = "/api/v1/node",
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
    patch_file(&state, &headers, config::node::FILE, &body).await
}

/// Replace the whole file with the text in the body.
#[utoipa::path(
    put,
    path = "/api/v1/server",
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
    let payload = Payload::ReplaceFile {
        path: PathBuf::from(config::server::FILE),
        content: body,
    };
    apply(&state, &headers, payload).await
}

#[utoipa::path(
    put,
    path = "/api/v1/node",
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
    let payload = Payload::ReplaceFile {
        path: PathBuf::from(config::node::FILE),
        content: body,
    };
    apply(&state, &headers, payload).await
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
    path = "/api/v1/revisions",
    responses((status = 200, body = Vec<Revision>, description = "What has been applied")),
)]
async fn revisions(State(state): State<ApiState>) -> axum::response::Response {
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
    path = "/api/v1/revisions/{revision}/rollback",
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
    apply(&state, &headers, Payload::Rollback { to: revision }).await
}

/// What a change answers with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Applied {
    /// The revision the change became.
    pub revision: u64,
    /// The identifier it was recorded under, so a client can ask about it.
    pub command: String,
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
    apply(state, headers, payload).await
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
        Some(Ok(key)) => config::command_id_for_key("api", key, &payload),
        Some(Err(_)) => {
            return Problem::bad_request("the idempotency key is not text").into_response();
        }
        None => config::command_id("api", &payload, against.unwrap_or(state.live.revision())),
    };

    let command = Command {
        id: id.clone(),
        // Who this was is `10-auth-tokens.md`'s to say. Until then the socket is
        // the boundary: reaching it means being on this machine in the service
        // group, and the audit row says so rather than naming somebody it cannot
        // identify.
        origin: config::ChangeOrigin::Api {
            user: "api".to_string(),
        },
        revision: against,
        payload,
    };

    let config = std::sync::Arc::clone(&state.config);
    let now = now_seconds();
    let id_for_answer = command.id.to_string();
    let writing = tokio::task::spawn_blocking(move || config.submit(command, now));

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
                     outcome, or read /api/v1/revisions and look for that \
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
// A `Problem` is a response body rather than an error carried up a stack: this
// returns one, the caller writes it out, and nothing propagates. So the size the
// lint is about is paid once on a request that is already refused, and boxing it
// would add an allocation to buy nothing.
#[allow(clippy::result_large_err)]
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
        revisions,
        rollback,
    ),
    components(schemas(Health, Revision, Applied, Problem)),
    info(
        title = "Ariadne",
        description = "The management API. Every change is a command and every read is what the server is running.",
    )
)]
pub struct ApiDoc;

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
        let (dir, state, manager) = crate::testing::served();
        (dir, crate::router(state), manager)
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
        Request::builder()
            .method("PATCH")
            .uri("/api/v1/server")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn get(path: &str) -> Request<Body> {
        Request::builder().uri(path).body(Body::empty()).unwrap()
    }

    /// Every route is in the schema. A route without an entry is a route nobody
    /// outside can discover, and this is the test that catches one being added
    /// without documentation.
    #[tokio::test]
    async fn every_route_is_in_the_schema() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/v1/openapi.json")).await;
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

    /// A read answers from the snapshot, which is what the server is running.
    #[tokio::test]
    async fn a_read_answers_what_is_running() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/v1/health")).await;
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

        let request = Request::builder()
            .method("PATCH")
            .uri("/api/v1/server")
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
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/server")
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

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/revisions/1/rollback")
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

        let (status, body) = call(&router, get("/api/v1/revisions")).await;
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

        let request = Request::builder()
            .method("PUT")
            .uri("/api/v1/server")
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
        let request = Request::builder()
            .method("PUT")
            .uri("/api/v1/server")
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
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/server")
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
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/server")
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
        let request = Request::builder()
            .method("PATCH")
            .uri("/api/v1/server")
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
        for path in ["/api/v1/server", "/api/v1/node", "/api/v1/health"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(
                response.headers().get("etag").unwrap(),
                "\"1\"",
                "{path} answered without the revision it answered from"
            );
        }

        // And the tag a read gives is a tag a change is accepted against.
        let request = Request::builder()
            .method("PATCH")
            .uri("/api/v1/server")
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

        let (status, body) = call(&router, get("/api/v1/server")).await;
        assert_eq!(status, StatusCode::OK);
        let settings: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(settings["max_retries"], 6, "{body}");

        let (_, health) = call(&router, get("/api/v1/health")).await;
        let health: serde_json::Value = serde_json::from_str(&health).unwrap();
        assert_eq!(health["revision"], 2);
    }

    /// A refusal reaches `/health`, so a monitoring system sees that something
    /// tried to change the configuration and the server would not have it.
    #[tokio::test]
    async fn health_reports_the_last_refusal() {
        let (_dir, router, _) = served();
        let (_, before) = call(&router, get("/api/v1/health")).await;
        assert!(!before.contains("last_failure"), "{before}");

        call(&router, patch(r#"{"max_retries":900}"#)).await;

        let (_, after) = call(&router, get("/api/v1/health")).await;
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
        let (_, body) = call(&router, get("/api/v1/openapi.json")).await;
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
                let request = Request::builder()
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
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/server")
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
