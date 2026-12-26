//! `POST /api/zones/{id}/refresh`: a refresh of a stub zone that learns its servers, of a
//! secondary zone, or of the local root, now.
//!
//! The route checks the zone against the view, then hands an ask to the refresh task of its kind
//! over a bounded channel and waits for its answer for [`ANSWER_WAIT`] at most. The task owns the
//! floor of a minute between two tries, so it decides whether the ask starts one. The route makes
//! no revision and writes nothing. It reads no `If-Match` and no `Idempotency-Key`: a repeat meets
//! the floor, which answers it. The body `{"full": true}` asks a secondary zone for a whole
//! transfer with no check of the serial first, and a stub refuses it.
//!
//! The answer comes back through a function that the ask carries, which sends it on a `oneshot`.
//! At the end of the wait the route closes its end and takes an answer that came before the close.
//! After the close a send fails, so the function tells the task that nobody took the answer, and
//! the task starts nothing. So an answer of `refresh-busy` started nothing.
//!
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it.

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::time::{Duration, SystemTime};
use tadoru_core::rights::Level;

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
        asked(&self.asks, zone, false, (None, None))
            .await
            .map_err(|unanswered| Refreshed::Stub.unanswered(unanswered))
    }
}

/// Why an ask got no answer of the refresh task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// No task takes asks: there is none, its queue is closed, or it dropped the ask with no
    /// answer.
    NotRunning,
    /// The queue of asks is full, or the task did not answer within [`ANSWER_WAIT`]. The task
    /// starts nothing for the ask.
    Busy,
}

/// Hand the ask for `zone`, with `full`, the token `root` of a local root and the `apex` that the
/// caller was asked for, to the task at the
/// other end of `asks`, and wait [`ANSWER_WAIT`] at most for its answer.
pub(crate) async fn asked(
    asks: &tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    zone: zone::ZoneId,
    full: bool,
    (root, apex): (Option<u64>, Option<dns_proto::Name<'static>>),
) -> Result<zone::RefreshAsked, Unanswered> {
    let (answer, mut answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
    match asks.try_send(zone::RefreshAsk {
        zone,
        full,
        root,
        apex,
        reply,
    }) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => return Err(Unanswered::Busy),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            return Err(Unanswered::NotRunning);
        }
    }
    match tokio::time::timeout(ANSWER_WAIT, &mut answered).await {
        Ok(Ok(asked)) => Ok(asked),
        // The task dropped the ask with no answer: it ended with the ask in its queue.
        Ok(Err(_)) => Err(Unanswered::NotRunning),
        Err(_) => late(answered),
    }
}

/// The end of a wait that ran out: close `answered`, then take an answer that came before the
/// close. After the close a send fails, so the reply of the ask gives `false`, and the task starts
/// nothing for it.
pub(crate) fn late(
    mut answered: tokio::sync::oneshot::Receiver<zone::RefreshAsked>,
) -> Result<zone::RefreshAsked, Unanswered> {
    answered.close();
    answered.try_recv().map_err(|_| Unanswered::Busy)
}

/// What an ask to refresh a stub zone or a secondary zone did.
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

/// The body of an ask: empty, the JSON object `{}`, or `{"full": true}`. The route reads a JSON
/// object, so another JSON value, such as `[]`, is refused as a key that it does not know is.
#[derive(Debug, Default, utoipa::ToSchema)]
pub struct RefreshBody {
    /// For a secondary zone and the local root: ask for a whole transfer (AXFR), with no check of
    /// the serial first.
    /// Absent or `false` asks as the timers do. A stub zone refuses `true`.
    #[schema(nullable = false)]
    pub full: Option<bool>,
}

/// The time `at` in whole seconds since 1970, rounded up, so it is never before `at`.
pub(crate) fn seconds_up(at: SystemTime) -> UnixSeconds {
    let since = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let whole = since.as_secs() + u64::from(since.subsec_nanos() > 0);
    UnixSeconds::new(i64::try_from(whole).unwrap_or(i64::MAX))
}

/// Refresh a stub zone that learns its servers, a secondary zone or the local root, now: ask its
/// primaries the questions of its timers before the timers say, at most once a minute.
///
/// The minute counts from the start of the last try, whatever started it: the timers, a revision
/// or an ask. Inside it, and while a refresh of the zone runs, an ask starts nothing. For a
/// secondary zone and the local root, `{"full": true}` asks for a whole transfer with no check of the serial first.
/// The answer says what the ask did. Read the zone again for the result.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
/// A stub zone and the local root need the right on `zones`.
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
        description = "Optional: empty, the JSON object `{}`, or `{\"full\": true}`, which asks a secondary zone for a whole transfer. Any other key is refused",
        example = json!({}),
    ),
    responses(
        (status = 202, body = RefreshAsked, description = "The refresh task took the ask. `started` says whether it started a refresh, `running` whether one runs, and `queued` whether the zone waits for a free place", example = json!({"zone": "corp-example", "started": true, "running": true, "queued": false, "next_refresh_at": 1795680060})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone (`bad-request`), or the body is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no stub zone and no local root with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A primary zone, a catalog zone or a static stub, which has nothing to refresh (`zone-kind`). Or a stub zone that learns its servers with `{\"full\": true}`, which only a secondary zone and the local root take (`zone-kind` with the setting `kind`). Or `zone.toml` turns the zone off, so the task does not refresh it (`zone-off`). Or a local root while the resolver forwards or does not check its answers by DNSSEC, so it takes no copy (`zone-idle`). Or the refresh task does not follow the zone yet, as for a moment after a revision, or waits to forget it (`zone-pending`): ask again"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A body without the JSON content type"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body holds a key other than `full`, `full` is not `true` or `false`, or the body is not a JSON object (`unreadable-body`)"),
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
    let caller = auth::writer_or_socket(
        state,
        headers,
        local,
        client,
        Needs::Zone(Level::Modify),
        now_seconds,
    )
    .await?;
    refreshed_by(state, headers, &caller, path, body).await
}

/// [`refreshed`] for `caller`, whom the handler proved.
async fn refreshed_by(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    path: Result<Path<String>, PathRejection>,
    body: &[u8],
) -> Result<RefreshAsked, Problem> {
    let id = crate::zones::zone_for(state, caller, path, Needs::Zone(Level::Modify))?;
    let full = full_of(headers, body)?;
    // The caller is asked for the zone in the view that gives its kind, and the task gets the apex of
    // that view.
    let view = state
        .config
        .zones()
        .zone_view()
        .ok_or_else(|| Problem::unavailable("the state of the zones is not published yet"))?;
    caller
        .may_change(state, &view.snapshot, &id)
        .map_err(|refused| caller.refusal(state, &id, &refused))?;
    let (kind, root) = kind_of(state, &view, &id, full)?;
    // A right on one zone covers the refresh of a secondary. A stub and the local root say whom the
    // resolver asks for a part of the names, so they take the right on all zones.
    if kind != Refreshed::Secondary {
        caller
            .may_change_zones(state)
            .map_err(|refused| caller.told(state, &refused))?;
    }
    let apex = config::apex_in(&view.snapshot, &id);
    let ended = match kind {
        Refreshed::Stub => state.stub_refresh.is_none(),
        Refreshed::Secondary | Refreshed::LocalRoot => state.secondary_refresh.is_none(),
    };
    // With no end of the task of the kind, no task refreshes the zones of the kind.
    if ended {
        return Err(kind.unanswered(Unanswered::NotRunning));
    }
    tracing::info!(
        actor = caller.id.as_str(),
        zone = %id,
        kind = kind.name(),
        full,
        "an operator asked for a refresh of a zone now"
    );
    let begun = acts::begin(state, &caller.acting, What::RefreshZone(id.clone())).await?;
    let asked = match (kind, &state.stub_refresh, &state.secondary_refresh) {
        (Refreshed::Stub, Some(refresh), _) => {
            asked(&refresh.asks, id.clone(), false, (None, apex)).await
        }
        (Refreshed::Secondary | Refreshed::LocalRoot, _, Some(refresh)) => {
            refresh.ask(id.clone(), full, (root, apex)).await
        }
        _ => Err(Unanswered::NotRunning),
    };
    // The row says whether the task took the ask, and an ask that changes nothing did nothing. How the
    // transfer went is with the zone.
    begun
        .end(match &asked {
            Ok(zone::RefreshAsked::NotFollowed) => Ended::Failed("zone-pending"),
            Ok(zone::RefreshAsked::Running { .. }) => Ended::Failed("refresh-running"),
            Ok(zone::RefreshAsked::InsideFloor { .. }) => Ended::Failed("refreshed-lately"),
            Ok(zone::RefreshAsked::Started { .. } | zone::RefreshAsked::Waiting) => Ended::Done,
            Err(Unanswered::NotRunning) => Ended::Failed("refresh-not-running"),
            Err(Unanswered::Busy) => Ended::Failed("refresh-busy"),
        })
        .await;
    let asked = asked.map_err(|unanswered| kind.unanswered(unanswered))?;
    let (started, running, next) = match asked {
        zone::RefreshAsked::Started { next_refresh_at } => (true, true, Some(next_refresh_at)),
        zone::RefreshAsked::Running { next_refresh_at } => (false, true, Some(next_refresh_at)),
        zone::RefreshAsked::InsideFloor { next_refresh_at } => {
            (false, false, Some(next_refresh_at))
        }
        zone::RefreshAsked::Waiting => (false, false, None),
        zone::RefreshAsked::NotFollowed => return Err(pending(kind, &id)),
    };
    Ok(RefreshAsked {
        zone: id.as_str().to_owned(),
        started,
        running,
        queued: next.is_none(),
        next_refresh_at: next.map(seconds_up),
    })
}

/// The `full` of `body`: `false` for an empty body, `{}` and `{"full": false}`. Any other key, a
/// `full` that is not a boolean, and a JSON value that is not an object are refused.
fn full_of(headers: &HeaderMap, body: &[u8]) -> Result<bool, Problem> {
    if body.is_empty() {
        return Ok(false);
    }
    let keys: serde_json::Map<String, serde_json::Value> = crate::problem::json_of(headers, body)?;
    let unreadable = |detail: String| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unreadable-body",
            "The body is not one this route can use",
            detail,
        )
    };
    let mut full = false;
    for (key, value) in &keys {
        match (key.as_str(), value) {
            ("full", serde_json::Value::Bool(value)) => full = *value,
            ("full", other) => {
                return Err(unreadable(format!(
                    "the key \"full\" takes true or false, and it holds {other}"
                )));
            }
            (key, _) => {
                return Err(unreadable(format!(
                    "the body takes the key \"full\" alone, and it holds {key:?}. Send no body, \
                     {{}}, or {{\"full\": true}}"
                )));
            }
        }
    }
    Ok(full)
}

/// The kind of zone that an ask refreshes, which picks its task and the words of its answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refreshed {
    /// A stub zone that learns its servers.
    Stub,
    /// A secondary zone.
    Secondary,
    /// The local root, which the task of the secondary zones refreshes.
    LocalRoot,
}

impl Refreshed {
    /// The name of the kind in the log.
    const fn name(self) -> &'static str {
        match self {
            Self::Stub => "stub",
            Self::Secondary => "secondary",
            Self::LocalRoot => "local_root",
        }
    }

    /// The words for one zone of the kind.
    const fn zone_words(self) -> &'static str {
        match self {
            Self::Stub => "stub zone",
            Self::Secondary => "secondary zone",
            Self::LocalRoot => "local root",
        }
    }

    /// The words for the zones that the task of the kind refreshes.
    const fn zones_words(self) -> &'static str {
        match self {
            Self::Stub => "the stub zones that learn their servers",
            Self::Secondary => "the secondary zones",
            Self::LocalRoot => "the local root",
        }
    }

    /// The problem of an ask that the task of the kind did not answer.
    fn unanswered(self, unanswered: Unanswered) -> Problem {
        match unanswered {
            Unanswered::NotRunning => Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "refresh-not-running",
                "No refresh task runs",
                format!(
                    "no task refreshes {}, so nothing can take the ask",
                    self.zones_words()
                ),
            ),
            Unanswered::Busy => Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "refresh-busy",
                "The refresh task is busy",
                format!(
                    "the queue of asks is full, or the task that refreshes {} did not answer \
                     within 2 seconds. Nothing started. Ask again",
                    self.zones_words()
                ),
            ),
        }
    }
}

/// The `409 zone-pending` of zone `id` of `kind`, which the task does not follow as the running
/// revision holds it.
fn pending(kind: Refreshed, id: &zone::ZoneId) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "zone-pending",
        "The refresh task does not follow this zone yet",
        format!(
            "the refresh task does not follow the {} {id} as the running revision holds it yet, \
             as for a moment after a revision, or it waits to forget the zone. Nothing started. \
             Ask again",
            kind.zone_words()
        ),
    )
}

/// The kind of `id` in the view where an ask with `full` can refresh it, with the token of the
/// local root where it is one, or the problem that says what the view holds. The kind is judged
/// first, then whether the zone is on.
fn kind_of(
    state: &ApiState,
    view: &config::command::view::ZoneView,
    id: &zone::ZoneId,
    full: bool,
) -> Result<(Refreshed, Option<u64>), Problem> {
    let kind = |detail: String| {
        Problem::new(
            StatusCode::CONFLICT,
            "zone-kind",
            "The kind of this zone does not take this route",
            detail,
        )
    };
    let off =
        |detail: String| Problem::new(StatusCode::CONFLICT, "zone-off", "The zone is off", detail);
    if let Some(stub) = view.snapshot.stubs.iter().find(|stub| stub.id() == id) {
        return match (stub.source(), full, stub.enabled()) {
            (zone::StubSource::Static(_), _, _) => Err(kind(format!(
                "{id} is a static stub, whose servers are in its records.zone, so it has nothing \
                 to refresh. A stub with primaries learns its servers and takes a refresh"
            ))),
            (zone::StubSource::Learned { .. }, true, _) => Err(Problem {
                setting: Some(String::from("kind")),
                ..kind(format!(
                    "{id} is a stub zone that learns its servers, and only a secondary zone \
                     takes a whole transfer. Send no body, or {{}}"
                ))
            }),
            (zone::StubSource::Learned { .. }, false, false) => Err(off(format!(
                "zone.toml turns the stub {id} off, so it has no route and no refresh. Turn it \
                 on, and it asks its primaries at once"
            ))),
            (zone::StubSource::Learned { .. }, false, true) => Ok((Refreshed::Stub, None)),
        };
    }
    if let Some(local) = view
        .snapshot
        .local_root
        .as_ref()
        .filter(|zone| zone.id() == id)
    {
        return match settings::local_root_state::RootUse::of(local, &view.snapshot.server) {
            // The ask names the local root that the view holds by its token, so a task that
            // follows another zone at the id when the ask reaches it starts nothing. A state of
            // the local root of another revision than the view is not the one that it holds.
            settings::local_root_state::RootUse::Usable => {
                let held = state.live.local_root();
                match held.revision() == view.snapshot.revision {
                    true => Ok((Refreshed::LocalRoot, Some(held.since().value()))),
                    false => Err(pending(Refreshed::LocalRoot, id)),
                }
            }
            settings::local_root_state::RootUse::Off => Err(off(format!(
                "zone.toml turns the local root {id} off, so the refresh task does not follow it. \
                 Turn it on to refresh it"
            ))),
            settings::local_root_state::RootUse::Forwarding
            | settings::local_root_state::RootUse::NotValidating => Err(Problem::new(
                StatusCode::CONFLICT,
                "zone-idle",
                "The local root is idle",
                format!(
                    "the resolver forwards, or does not check its answers by DNSSEC, so the local \
                     root {id} takes no copy. Set resolution = \"recurse\" and \
                     dnssec_validation = true in server.toml to use it"
                ),
            )),
        };
    }
    let zone = view
        .snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id);
    if view.snapshot.secondaries.contains(id) {
        return match zone.is_some_and(|zone| zone.enabled()) {
            true => Ok((Refreshed::Secondary, None)),
            false => Err(off(format!(
                "zone.toml turns the secondary zone {id} off, so the refresh task does not \
                 follow it. Turn it on to refresh it"
            ))),
        };
    }
    match zone.is_some() {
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

#[cfg(test)]
mod tests;

// The secondary zones of these tests need a manager that takes the kind, through a hook of
// `config` that a build with debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_tests;

// These tests publish a view of the applier through a hook of `config` that a build with debug
// assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_root_tests;
