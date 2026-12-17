//! The answers that the routes of the query log and of the stats share: a body of leased chunks
//! with the deadline of its delivery, and the map of each refusal of the log to its status.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;

use crate::Problem;

/// The answer of a read whose body is `next`, a source of leased chunks of JSON. The watch of the
/// connection holds it with the deadline of a leased delivery, and the transport holds each chunk
/// with its share of the lease of the read until it drops it.
pub(super) fn leased(
    watch: Option<axum::Extension<crate::logs::Watch>>,
    next: impl FnMut() -> Option<query_log::BodyChunk> + Send + 'static,
) -> axum::response::Response {
    // Each connection of the server carries a watch. A request with none comes from a test that
    // calls the router alone.
    let Some(axum::Extension(watch)) = watch else {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        return answer(crate::logs::Watch::new().register_leased(next));
        #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
        return Problem::unavailable(
            "this connection cannot watch the delivery of an answer of the query log",
        )
        .into_response();
    };
    answer(watch.register_leased(next))
}

fn answer(delivery: crate::logs::Delivery) -> axum::response::Response {
    let mut response = (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        axum::body::Body::new(delivery),
    )
        .into_response();
    response.extensions_mut().insert(crate::logs::Leased);
    response
}

/// A refusal with `Retry-After: 1`.
fn retry(problem: Problem) -> axum::response::Response {
    let mut response = problem.into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// The 503 of a read while a redaction runs.
pub(super) fn still_clearing() -> axum::response::Response {
    retry(Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-clearing",
        "A redaction runs",
        "a redaction of the query log runs, and the log and its statistics answer again once \
         it ends. Try again in a second",
    ))
}

/// The 429 of a read that got no place, no thread or no room within its bounds.
pub(super) fn busy(what: &str) -> axum::response::Response {
    retry(Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "The query log is busy",
        format!("{what}. Try again in a second"),
    ))
}

/// The 503 of the log before the run has its ids, or while its place settles.
pub(super) fn starting() -> axum::response::Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "query-log-starting",
        "The query log is opening",
        "the query log is still starting: it reads its segments and counts the hour that is \
         open. The server answers DNS meanwhile. Try again in a moment",
    )
    .into_response()
}

/// The answer of a log that the routes cannot read now: starting, or off with `nothing` as its
/// detail and the reason where one is known.
pub(super) fn unready(unready: query_log::Unready, nothing: &str) -> axum::response::Response {
    match unready {
        query_log::Unready::Starting => starting(),
        query_log::Unready::Off(Some(off)) => {
            Problem::unavailable(format!("{nothing}: {off}")).into_response()
        }
        query_log::Unready::Off(None) => Problem::unavailable(nothing).into_response(),
    }
}

/// The answer of a fault of a read, with `title` for a person.
fn fault_answer(title: &str, fault: &query_log::Fault) -> axum::response::Response {
    match fault.kind() {
        query_log::FaultKind::Ended => Problem::unavailable(format!(
            "the query log writes nothing more until a restart, and its reads end: {fault}"
        ))
        .into_response(),
        query_log::FaultKind::NoRoom => Problem::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "no-room",
            "There is not room to read the query log",
            format!("the disk of the query log has no room for this read: {fault}"),
        )
        .into_response(),
        query_log::FaultKind::Busy => busy("a backup holds a file of the query log"),
        query_log::FaultKind::Io | query_log::FaultKind::Damaged => {
            Problem::storage(title, fault.to_string()).into_response()
        }
    }
}

/// The answer of a read of the log that refused.
pub(super) fn read_error(error: &query_log::ReadError) -> axum::response::Response {
    match error {
        query_log::ReadError::Clearing => still_clearing(),
        query_log::ReadError::Busy(_) => busy(
            "the read got no thread, no room in the cache of the index, or no progress within \
             its bounds",
        ),
        query_log::ReadError::Refused(problem) => {
            super::query_cursor::refused(problem).into_response()
        }
        query_log::ReadError::Fault(fault) => {
            fault_answer("The query log could not be read", fault)
        }
    }
}

/// The answer of a read of the stats that refused.
pub(super) fn stats_error(error: &query_log::StatsError) -> axum::response::Response {
    match error {
        query_log::StatsError::Clearing => still_clearing(),
        query_log::StatsError::Busy => busy(
            "the read of the statistics got no place within 1 second, no thread, or no room in \
             the catalog of the month files",
        ),
        query_log::StatsError::Range => Problem::new(
            StatusCode::BAD_REQUEST,
            "range-too-long",
            "The range is too long",
            error.to_string(),
        )
        .into_response(),
        query_log::StatsError::Refused(problem) => {
            Problem::bad_request(problem.clone()).into_response()
        }
        query_log::StatsError::Fault(fault) => {
            fault_answer("The statistics could not be read", fault)
        }
    }
}
