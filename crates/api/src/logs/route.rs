//! `GET /api/logs`: the recent lines of the log, from the ring alone.
//!
//! The role guard refuses a caller with no credential and a viewer before this handler: its row
//! needs an operator or an admin, and the word of the kernel on the socket proves nobody for it.
//! The handler proves its caller again in its first lines, as every protected handler does.
//! It reads the query next, then takes one of the two permits of the reads.
//! The read of the ring and the JSON of the page run on a blocking thread. The page holds the
//! permit, and the thread gives the page to the [`super::Watch`] of its connection as it builds
//! it, so the deadline of 30 seconds starts then. The body of the answer is the delivery that the
//! watch hands back, so the permit goes back with the last chunk of the page, when the body drops,
//! or at the deadline.

use crate::guard::Needs;
use std::sync::{Arc, Mutex, PoisonError};
use tadoru_core::rights::Section;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::watch::Delivery;
use super::{LogsQuery, Miscounted, Reader, Watch, decode, page};
use crate::ApiState;
use crate::problem::Problem;

/// The ring of the log as the route reads it: the reader, and the permits of the reads.
#[derive(Clone, Debug)]
pub struct Served {
    reader: Reader,
    reads: Arc<Semaphore>,
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    hooks: Arc<hooks::Hooks>,
}

impl Served {
    /// The end of the ring that this route reads.
    pub(crate) fn reader(&self) -> Reader {
        self.reader.clone()
    }

    /// The most reads of the ring at once, for the whole server.
    pub const READS: usize = 2;

    /// The route over the ring of `reader`.
    #[must_use]
    pub fn new(reader: Reader) -> Self {
        Self {
            reader,
            reads: Arc::new(Semaphore::new(Self::READS)),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks: Arc::default(),
        }
    }
}

/// The page of one read: the octets of its JSON and the permit of the read. The watch of its
/// connection holds it until it is sent, so both live until the last chunk is out, the body drops,
/// or the deadline passes.
struct Page {
    json: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Page {
    fn as_ref(&self) -> &[u8] {
        &self.json
    }
}

/// The permit of a read on its way to the blocking thread. Tokio drops the
/// closure of an aborted blocking task only when a thread of the pool takes it, so a permit moved
/// into the closure would stay held while the pool is busy. The closure takes the permit as it
/// starts, and the end of the handler takes it back where it is still there. One lock decides who
/// has it, so no read runs without its permit, and a read that was cancelled in the queue holds
/// none.
pub(crate) type Handoff = Arc<Mutex<Option<OwnedSemaphorePermit>>>;

/// Take the permit out of `handoff`, whichever side asks.
pub(crate) fn take(handoff: &Handoff) -> Option<OwnedSemaphorePermit> {
    handoff
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// The blocking task of a read, while the handler waits on it. Its drop, at the end of the handler
/// or when the handler is dropped, aborts a task that has not started and gives the permit back
/// where the task has not taken it. A task that runs goes on to its end, and its page drops with
/// the result that nobody takes.
pub(crate) struct Reading<T> {
    pub(crate) task: tokio::task::JoinHandle<T>,
    pub(crate) handoff: Handoff,
}

impl<T> Drop for Reading<T> {
    fn drop(&mut self) {
        self.task.abort();
        drop(take(&self.handoff));
    }
}

/// What the blocking task of a read gave.
enum Built {
    /// The body of the page, which the watch of the connection holds.
    Page(Delivery),
    Miscounted(Miscounted),
    /// The handler ended before the task started, and took the permit back.
    Cancelled,
}

/// The recent lines of the log, from the ring of the server: the newest lines, a page of the
/// past with `before`, or a poll with `after`.
///
/// `level`, `since`, `until`, `source` and `text` filter the lines, and the cursors page through
/// the lines that match, each once. `text` searches the whole line as the log wrote it, which is
/// what `line` shows: its time, its level and its target are part of it.
///
/// The ring keeps the last 10,000 lines, or 4 MiB of them, from the start of the server, at the
/// levels that the log writes. Two reads run at once for the whole server. A page stops at
/// `limit` lines, or at the first line that takes its JSON to 1 MiB or past it, so it can hold that
/// line more. A page that the client does not take within 30 seconds of its build loses its bytes,
/// and its connection closes gracefully: the other streams of HTTP/2 finish within 10 seconds.
///
/// Role: operator or admin. The word of the kernel on the socket proves nobody for this route,
/// so a call on the socket needs a token or a session.
#[utoipa::path(
    get,
    path = "/api/logs",
    tag = "logs",
    params(LogsQuery),
    responses(
        (status = 200, body = super::LogPage, description = "A page of the recent lines of the log, by level and by time. `older` and `more_newer` say that more lines match"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A parameter given twice, or one that is not text: the detail is `a parameter is given twice, or is not text`. Or a value that does not read: a level, a number of seconds, a cursor, a `limit` out of 1 to 1000, `since` past `until`, or `before` with `after`, where the detail names the parameter and not its value"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Two reads of the log run already (`logs-busy`), with `Retry-After: 1`"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The read of the log failed. The detail names the task, and the log says why"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "This server keeps no recent lines, or this connection cannot watch the delivery of a page (`logs-unavailable`)"),
    ),
)]
pub(crate) async fn logs(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<Watch>>,
    asked: Result<Query<LogsQuery>, QueryRejection>,
) -> Response {
    // The guard proved the caller already. The handler does it again, so a route that a later
    // change takes out of the guard still needs the right to view the logs.
    if let Err(problem) = crate::auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Logs),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // The query is read before the permit, so a bad one costs no read.
    let Ok(Query(asked)) = asked else {
        return Problem::bad_request("a parameter is given twice, or is not text").into_response();
    };
    let query = match decode(&asked) {
        Ok(query) => query,
        Err(refused) => return Problem::bad_request(refused.to_string()).into_response(),
    };
    let Some(served) = state.logs.clone() else {
        return unavailable("this server keeps no recent lines of its log").into_response();
    };
    // A page goes out only with the deadline of its delivery, which the transport watches.
    let Some(axum::Extension(watch)) = watch else {
        return unavailable("this connection cannot watch the delivery of a page of the log")
            .into_response();
    };
    let Ok(permit) = Arc::clone(&served.reads).try_acquire_owned() else {
        return busy().into_response();
    };
    let handoff: Handoff = Arc::new(Mutex::new(Some(permit)));
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    served.hooks.spawn().await;
    let reading = Reading {
        task: tokio::task::spawn_blocking({
            let handoff = Arc::clone(&handoff);
            let served = served.clone();
            move || build(&served, &query, &watch, &handoff)
        }),
        handoff,
    };
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    served.hooks.collect().await;
    let mut reading = reading;
    let built = (&mut reading.task).await;
    drop(reading);
    match built {
        Ok(Built::Page(delivery)) => (
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            axum::body::Body::new(delivery),
        )
            .into_response(),
        Ok(Built::Miscounted(miscounted)) => {
            tracing::error!(%miscounted, "a page of the log was not the size that it was counted at");
            failed(&format!(
                "the page was not the size that it was counted at: {miscounted}"
            ))
            .into_response()
        }
        Ok(Built::Cancelled) => failed("the read was cancelled").into_response(),
        Err(error) => failed(&crate::problem::ended(&error).to_string()).into_response(),
    }
}

/// The work of the blocking thread: take the permit, read the ring, write the page, and register
/// it with the watch of its connection, so its deadline starts as it exists.
fn build(served: &Served, query: &super::Query, watch: &Watch, handoff: &Handoff) -> Built {
    let Some(permit) = take(handoff) else {
        return Built::Cancelled;
    };
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    served.hooks.read();
    let snapshot = served.reader.read(query);
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    served.hooks.gate();
    let paged = page(&snapshot);
    drop(snapshot);
    match paged {
        Ok(paged) => Built::Page(watch.register(Page {
            json: paged.json,
            _permit: permit,
        })),
        Err(miscounted) => Built::Miscounted(miscounted),
    }
}

/// The `503` of a route with no ring, or a connection with no watch.
fn unavailable(detail: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "logs-unavailable",
        "The recent lines of the log cannot be read here",
        detail,
    )
}

/// The `429` of a third read, with `Retry-After: 1`.
fn busy() -> Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "logs-busy",
        "Two reads of the log run already",
        "two reads of the log run at once. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// The `500` of a read that failed.
fn failed(detail: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The read of the log failed",
        format!("the read of the log failed: {detail}"),
    )
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod hooks;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
