//! `POST /api/zones/{id}/refresh`: a refresh of a stub zone that learns its servers, now.
//!
//! The route checks the zone against the view, then hands an ask to the refresh task of the
//! binary over a bounded channel and waits for its answer for [`ANSWER_WAIT`] at most. The task
//! owns the floor of a minute between two tries, so it decides whether the ask starts one. The
//! route makes no revision and writes nothing. It reads no `If-Match` and no `Idempotency-Key`: a
//! repeat meets the floor, which answers it.
//!
//! The answer comes back through a function that the ask carries, which sends it on a `oneshot`.
//! At the end of the wait the route closes its end and takes an answer that came before the close.
//! After the close a send fails, so the function tells the task that nobody took the answer, and
//! the task starts nothing. So an answer of `refresh-busy` started nothing.
//!
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it.

use std::time::{Duration, SystemTime};

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// How long the route waits for the answer of the refresh task.
pub const ANSWER_WAIT: Duration = Duration::from_secs(2);

/// The API's ends of the refresh on demand: the asks to the refresh task of the binary, and the
/// report of the tries that the task publishes, which a route reads and never writes.
#[derive(Debug, Clone)]
pub struct StubRefresh {
    asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    tries: crate::Published<zone::StubTries>,
}

impl StubRefresh {
    /// The ends over `asks`, whose receiver the task holds, and `tries`, which it stores.
    pub fn new(
        asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
        tries: crate::Published<zone::StubTries>,
    ) -> Self {
        Self { asks, tries }
    }

    /// The report of the tries that the task published last.
    pub fn tries(&self) -> arc_swap::Guard<std::sync::Arc<zone::StubTries>> {
        self.tries.load()
    }

    /// Hand the ask for `zone` to the task, and wait [`ANSWER_WAIT`] at most for its answer.
    pub async fn ask(&self, zone: zone::ZoneId) -> Result<zone::RefreshAsked, Problem> {
        let (answer, mut answered) = tokio::sync::oneshot::channel();
        let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
        match self.asks.try_send(zone::RefreshAsk {
            zone,
            full: false,
            reply,
        }) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => return Err(busy()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Err(not_running()),
        }
        match tokio::time::timeout(ANSWER_WAIT, &mut answered).await {
            Ok(Ok(asked)) => Ok(asked),
            // The task dropped the ask with no answer: it ended with the ask in its queue.
            Ok(Err(_)) => Err(not_running()),
            Err(_) => {
                // After the close a send fails, so the task starts nothing for this ask. An answer
                // that came before it is taken.
                answered.close();
                answered.try_recv().map_err(|_| busy())
            }
        }
    }
}

/// What an ask to refresh a stub zone did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RefreshAsked {
    /// The id of the zone.
    pub zone: String,
    /// Whether this ask started a refresh.
    pub started: bool,
    /// Whether a refresh of the zone runs as the task answers.
    pub running: bool,
    /// Whether the ask waits for a free place, because all four refreshes that run at once run.
    /// The refresh starts at the next free place.
    pub queued: bool,
    /// The first time, in seconds since 1970, from which an ask can start a refresh: a minute
    /// after the start of the last try, whatever started it. Inside that minute it is ahead of
    /// now. A refresh that runs past the minute gives now, and so does a refresh that started
    /// before a revision changed the stub, whose new start has not come yet. Absent where `queued`
    /// is true, because the try has not started.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub next_refresh_at: Option<UnixSeconds>,
}

/// The body of an ask: empty, or the JSON object `{}`. It takes no key yet. The route reads a JSON
/// object, so another JSON value, such as `[]`, is refused as a key is.
#[derive(Debug, Default, utoipa::ToSchema)]
pub struct RefreshBody {}

/// The time `at` in whole seconds since 1970, rounded up, so it is never before `at`.
pub(crate) fn seconds_up(at: SystemTime) -> UnixSeconds {
    let since = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let whole = since.as_secs() + u64::from(since.subsec_nanos() > 0);
    UnixSeconds::new(i64::try_from(whole).unwrap_or(i64::MAX))
}

/// Refresh a stub zone that learns its servers now: ask its primaries the questions of its timers
/// before the timers say, at most once a minute.
///
/// The minute counts from the start of the last try, whatever started it: the timers, a revision
/// or an ask. Inside it, and while a refresh of the zone runs, an ask starts nothing. The answer
/// says what the ask did. Read the zone again for the result.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/refresh",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Option<RefreshBody>,
        description = "Optional: empty, or the JSON object `{}`. Any key is refused",
        example = json!({}),
    ),
    responses(
        (status = 202, body = RefreshAsked, description = "The refresh task took the ask. `started` says whether it started a refresh, `running` whether one runs, and `queued` whether the zone waits for a free place", example = json!({"zone": "corp-example", "started": true, "running": true, "queued": false, "next_refresh_at": 1795680060})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone (`bad-request`), or the body is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator and no stub zone with this id"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A primary zone, a catalog zone or a static stub, which has nothing to refresh, or a secondary zone, which this build does not refresh yet (`zone-kind`). Or `zone.toml` turns the stub off, so it has no route and no refresh (`zone-off`). Or the refresh task does not follow the zone yet, as for a moment after a revision, or waits to forget it (`zone-pending`): ask again"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A body without the JSON content type"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body holds a key, such as `full`, which this build does not take, or it is not a JSON object (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet. Or no refresh task runs (`refresh-not-running`). Or the queue of asks is full, or the task did not answer within 2 seconds (`refresh-busy`): nothing started, so ask again"),
    ),
)]
pub async fn refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match refreshed(&state, &headers, local, client, path, &body).await {
        Ok(asked) => (StatusCode::ACCEPTED, axum::Json(asked)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The judgment of [`refresh`], in its order: the caller, the id, the body, the zone in the view,
/// then the ask.
async fn refreshed(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: &[u8],
) -> Result<RefreshAsked, Problem> {
    let caller = auth::writer_or_socket(state, headers, local, client, now_seconds).await?;
    let id = crate::zones::zone_id(path)?;
    if !body.is_empty() {
        let keys: serde_json::Map<String, serde_json::Value> =
            crate::problem::json_of(headers, body)?;
        if let Some(key) = keys.keys().next() {
            return Err(Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unreadable-body",
                "The body is not one this route can use",
                format!("the body takes no key, and it holds {key:?}. Send no body, or {{}}"),
            ));
        }
    }
    learned_stub(state, &id)?;
    let Some(refresh) = state.stub_refresh.as_ref() else {
        return Err(not_running());
    };
    tracing::info!(
        actor = caller.id.as_str(),
        zone = %id,
        "an operator asked for a refresh of a stub zone now"
    );
    let asked = refresh.ask(id.clone()).await?;
    let (started, running, next) = match asked {
        zone::RefreshAsked::Started { next_refresh_at } => (true, true, Some(next_refresh_at)),
        zone::RefreshAsked::Running { next_refresh_at } => (false, true, Some(next_refresh_at)),
        zone::RefreshAsked::InsideFloor { next_refresh_at } => {
            (false, false, Some(next_refresh_at))
        }
        zone::RefreshAsked::Waiting => (false, false, None),
        zone::RefreshAsked::NotFollowed => {
            return Err(Problem::new(
                StatusCode::CONFLICT,
                "zone-pending",
                "The refresh task does not follow this zone yet",
                format!(
                    "the refresh task does not follow the stub zone {id} as the running revision \
                     holds it yet, as for a moment after a revision, or it waits to forget the \
                     zone. Nothing started. Ask again"
                ),
            ));
        }
    };
    Ok(RefreshAsked {
        zone: id.as_str().to_owned(),
        started,
        running,
        queued: next.is_none(),
        next_refresh_at: next.map(seconds_up),
    })
}

/// Whether the view holds `id` as a stub zone that learns its servers and is on, or the problem
/// that says what it holds.
fn learned_stub(state: &ApiState, id: &zone::ZoneId) -> Result<(), Problem> {
    let view = state
        .config
        .zones()
        .zone_view()
        .ok_or_else(|| Problem::unavailable("the state of the zones is not published yet"))?;
    let kind = |detail: String| {
        Problem::new(
            StatusCode::CONFLICT,
            "zone-kind",
            "The kind of this zone does not take this route",
            detail,
        )
    };
    if let Some(stub) = view.snapshot.stubs.iter().find(|stub| stub.id() == id) {
        return match (stub.source(), stub.enabled()) {
            (zone::StubSource::Static(_), _) => Err(kind(format!(
                "{id} is a static stub, whose servers are in its records.zone, so it has nothing \
                 to refresh. A stub with primaries learns its servers and takes a refresh"
            ))),
            (zone::StubSource::Learned { .. }, false) => Err(Problem::new(
                StatusCode::CONFLICT,
                "zone-off",
                "The zone is off",
                format!(
                    "zone.toml turns the stub {id} off, so it has no route and no refresh. Turn \
                     it on, and it asks its primaries at once"
                ),
            )),
            (zone::StubSource::Learned { .. }, true) => Ok(()),
        };
    }
    if view.snapshot.secondaries.contains(id) {
        return Err(kind(format!(
            "{id} is a secondary zone, and this build refreshes no secondary zone yet"
        )));
    }
    let primary = view
        .snapshot
        .zones
        .iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id);
    match primary {
        true if crate::zone_catalog::is_catalog(&view.snapshot, id) => Err(kind(format!(
            "{id} is a catalog zone, whose records the server builds from the zones that name it, \
             so it has nothing to refresh"
        ))),
        true => Err(kind(format!(
            "{id} is a primary zone, which holds its own records, so it has nothing to refresh"
        ))),
        false => Err(Problem::not_found(format!("no zone {id}"))),
    }
}

/// No refresh task takes asks.
fn not_running() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "refresh-not-running",
        "No refresh task runs",
        "no task refreshes the stub zones that learn their servers, so nothing can take the ask",
    )
}

/// The task did not take the ask in time.
fn busy() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "refresh-busy",
        "The refresh task is busy",
        "the queue of asks is full, or the refresh task did not answer within 2 seconds. Nothing \
         started. Ask again",
    )
}

#[cfg(test)]
mod tests;
