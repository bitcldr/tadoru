//! `GET /api/debug-report`: what `tadoru debug-bundle` needs of the running server for a report of a
//! bug, on the socket alone.
//!
//! The doors of the network have no such route, so they answer 404. On the socket, the word of
//! the kernel stands for an operator, as for the other commands of the command line. The labels of
//! the counters are the real ones, and the command makes the stand-ins.
//!
//! One read runs at a time. Its permit goes back with the last chunk of the answer, when the body
//! drops, or at the deadline of the [`Watch`] of the connection.

use crate::guard::Needs;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tadoru_core::rights::Section;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tadoru_core::UnixMillis;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ApiState;
use crate::logs::route::{Handoff, Reading, take};
use crate::logs::{Delivery, LogPlace, Reader, Watch, counted};
use crate::problem::Problem;

/// The path of the route.
pub(crate) const PATH: &str = "/api/debug-report";

/// The most octets of the text of the counters and of the list of the places, as JSON writes them. The
/// names of their fields come on top.
const COUNTERS_BYTES: usize = 1024 * 1024;
const PLACES_BYTES: usize = 128 * 1024;
/// The most octets of the text of the log, in the same count.
const LINES_BYTES: usize = 1024 * 1024;

/// The text of the counters of this run, or `None` where no recorder runs.
type Counters = dyn Fn() -> Option<String> + Send + Sync;

/// What the route reads beside the state of the API, and the permit of its reads.
#[derive(Clone)]
pub struct Served {
    counters: Arc<Counters>,
    reads: Arc<Semaphore>,
}

impl Served {
    /// The route over `counters`, which gives the text of the metrics in the form of Prometheus. It
    /// is asked at each read, because the recorder can start after the API.
    pub fn new(counters: impl Fn() -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            counters: Arc::new(counters),
            reads: Arc::new(Semaphore::new(1)),
        }
    }
}

/// The query of the report. Another key, a key given twice and a value that is no boolean are refused.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReportQuery {
    /// Whether the answer holds `log_lines`, the text of the newest warnings and errors. `false` by
    /// default. The text can hold names of accounts, names and addresses of clients and of other
    /// servers, such as a forwarder, names of zones and of their records, names that clients asked for,
    /// paths, and a secret that stands in a wrong setting.
    #[serde(default)]
    #[param(required = false, default = false)]
    log_text: bool,
}

/// What a report of a bug holds of the running server.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DebugReport {
    /// The version of the server.
    pub version: &'static str,
    /// The commit of the build, absent where the build did not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub build: Option<&'static str>,
    /// The seconds since the start.
    pub uptime_seconds: u64,
    /// The settings whose change waits for a restart.
    pub waits_for_restart: Vec<String>,
    /// The counters, absent where `metrics_listen` is off since the start, or where its address did
    /// not bind.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub counters: Option<DebugCounters>,
    /// The places in the source that logged the warnings and the errors that the ring of recent
    /// lines holds, the one that logged last first.
    pub log_places: Vec<LogPlace>,
    /// The places that did not fit, which logged before the others.
    pub log_places_left_out: usize,
    /// The time of the first line that the ring holds, in milliseconds since 1970. The places count no
    /// line that came before it. Absent where the ring is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub log_since_ms: Option<UnixMillis>,
    /// The lines that never reached the ring since the start.
    pub log_lost: u64,
    /// The text of the newest warnings and errors of the ring, the oldest first, each as the log wrote
    /// it. Only with `log_text=true`, and absent without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub log_lines: Option<Vec<String>>,
    /// The warnings and errors that did not fit in `log_lines`, which are older than the others. Absent
    /// where `log_lines` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub log_lines_left_out: Option<usize>,
}

/// The counters of the server.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DebugCounters {
    /// The text form of Prometheus, with the labels as they are.
    pub text: String,
    /// Whether `text` ends before the last line of the counters, at the bound.
    pub cut: bool,
}

/// `text` up to the last whole line that keeps it within `bound` octets as JSON writes it.
fn cut(mut text: String, bound: usize) -> DebugCounters {
    let mut octets = 2_usize;
    let mut end = 0_usize;
    for line in text.split_inclusive('\n') {
        // The two quotes of the text of one line are not in the whole.
        octets = octets.saturating_add(counted(line) - 2);
        if octets > bound {
            break;
        }
        end += line.len();
    }
    let cut = end < text.len();
    text.truncate(end);
    DebugCounters { text, cut }
}

/// The octets of an answer and the permit of its read, which live until the last chunk is out, the
/// body drops, or the deadline passes.
struct Answer {
    json: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Answer {
    fn as_ref(&self) -> &[u8] {
        &self.json
    }
}

/// What a report of a bug needs of the running server: the version, the counters, and the places in
/// the source that logged warnings and errors.
///
/// `tadoru debug-bundle` reads it. The socket alone serves it, and `console_listen` and `api_listen`
/// answer 404. The labels of the counters are the real ones, such as the address of an upstream and
/// the ID of a zone. A place names a line of the source and never the text that was logged.
/// `log_text=true` adds the text of the newest warnings and errors, and never a line of another level.
///
/// The places come from the ring of recent lines, so they count no line that newer ones pushed out.
/// One read runs at a time for the whole server. Where bytes of an answer still wait for the client
/// after 30 seconds, the server drops them and closes the connection.
///
/// Role: operator or admin, or the server's own uid or root on the socket. Those two need no
/// credential. Where a request has one, the credential alone counts, so a bad one refuses them too.
#[utoipa::path(
    get,
    operation_id = "debug_report",
    path = "/api/debug-report",
    tag = "health",
    params(ReportQuery),
    responses(
        (status = 200, body = DebugReport, description = "What runs, on the socket alone. `counters` is absent where `metrics_listen` is off since the start, or where its address did not bind"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A query parameter that is not `log_text`, `log_text` given twice, or a value of it that is not `true` or `false`. Or two session cookies (`two-session-cookies`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another read of the report runs (`debug-report-busy`), with `Retry-After: 1`"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The read of the report failed, and the log says why"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing handed the API what the report reads, or this connection cannot watch the delivery of an answer (`debug-report-unavailable`)"),
    ),
)]
pub(crate) async fn read(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: crate::auth::FromSocket,
    client: crate::guard::Client,
    watch: Option<axum::Extension<Watch>>,
    asked: Result<Query<ReportQuery>, QueryRejection>,
) -> Response {
    // The guard proved the caller already. The handler does it again, so a route that a later
    // change takes out of the guard still needs the right to view the logs.
    if let Err(problem) = crate::auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::Logs),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // Before the permit, so a query that is refused costs no read.
    let Ok(Query(ReportQuery { log_text })) = asked else {
        return Problem::bad_request(
            "this route takes one query parameter, log_text, with the value true or false",
        )
        .into_response();
    };
    let (Some(process), Some(logs), Some(served)) = (
        state.info.clone(),
        state.logs.as_ref().map(crate::logs::Served::reader),
        state.debug_report.clone(),
    ) else {
        return unavailable("nothing handed the API what the report reads").into_response();
    };
    let Some(axum::Extension(watch)) = watch else {
        return unavailable("this connection cannot watch the delivery of an answer")
            .into_response();
    };
    let Ok(permit) = Arc::clone(&served.reads).try_acquire_owned() else {
        return busy();
    };
    let snapshot = state.live.snapshot();
    let waiting = crate::info::waits_for_restart(&state, &snapshot.node, &snapshot.server);
    let handoff: Handoff = Arc::new(Mutex::new(Some(permit)));
    let mut reading = Reading {
        task: tokio::task::spawn_blocking({
            let handoff = Arc::clone(&handoff);
            move || {
                let permit = take(&handoff)?;
                let report = report(&process, &served, &logs, waiting, log_text);
                let json = serde_json::to_vec(&report);
                Some(json.map(|json| {
                    watch.register(Answer {
                        json,
                        _permit: permit,
                    })
                }))
            }
        }),
        handoff,
    };
    let built: Result<Option<serde_json::Result<Delivery>>, _> = (&mut reading.task).await;
    drop(reading);
    match built {
        Ok(Some(Ok(delivery))) => (
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            axum::body::Body::new(delivery),
        )
            .into_response(),
        Ok(Some(Err(error))) => failed(&error.to_string()),
        Ok(None) => failed("the read was cancelled"),
        Err(error) => failed(&crate::problem::ended(&error).to_string()),
    }
}

/// The work of the blocking thread.
fn report(
    process: &crate::info::Process,
    served: &Served,
    logs: &Reader,
    waits_for_restart: Vec<String>,
    log_text: bool,
) -> DebugReport {
    let warnings = logs.warnings();
    let placed = warnings.places(PLACES_BYTES);
    let text = log_text.then(|| warnings.text(LINES_BYTES));
    let (log_lines, log_lines_left_out) = match text {
        Some(text) => (Some(text.lines), Some(text.left_out)),
        None => (None, None),
    };
    DebugReport {
        version: process.version,
        build: process.build,
        uptime_seconds: process.started.uptime(Instant::now()),
        waits_for_restart,
        counters: (served.counters)().map(|text| cut(text, COUNTERS_BYTES)),
        log_places: placed.places,
        log_places_left_out: placed.left_out,
        log_since_ms: placed.since_ms,
        log_lost: logs.lost(),
        log_lines,
        log_lines_left_out,
    }
}

fn unavailable(detail: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "debug-report-unavailable",
        "The report of the server cannot be read here",
        detail,
    )
}

/// The `429` of a second read, with `Retry-After: 1`.
fn busy() -> Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "debug-report-busy",
        "Another read of the report runs",
        "one read of the report runs at a time. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

fn failed(detail: &str) -> Response {
    tracing::error!(detail, "the read of the debug report failed");
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The read of the report failed",
        format!("the read of the report failed: {detail}"),
    )
    .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
