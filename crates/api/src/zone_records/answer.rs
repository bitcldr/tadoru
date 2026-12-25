//! The answers of a change of records, as the route sends them.
//!
//! A stored answer goes out as its row keeps it: its status, its `ETag` and its octets, so a
//! repeat of the key gets the first answer byte for byte. Every other answer is a
//! [`RecordProblem`], whose type is the rule that config names, with `Retry-After` where a wait is
//! known.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use config::command::record_answer::Stored;
use config::command::record_submit::PANICKED;
use config::command::record_submit::{AUDIT_RETRY, RecordChangeAnswer};

use super::RecordProblem;

/// How long a client waits past a quota whose window has no end that the ledger can hold: one
/// day, the window of a key (the task line of the route).
pub const ONE_DAY: u64 = 24 * 60 * 60;

/// The title of each type of an answer that no row keeps. One sentence each, as RFC 9457 asks of
/// a title.
fn title_of(token: &str) -> &'static str {
    match token {
        "over-quota" => "The quota of changes of records is full",
        "unavailable" => "That part of the server is not running",
        "stopping" => "The server is stopping",
        "out-of-time" => "The request ran out of time",
        "unsettled" => "A change of records has not settled",
        // Neutral: the detail says what decides it, the next start or a later build, and a title
        // that named a start sent a client to restart for a change that a restart does not clear.
        "recovery-owed" => "A change with this key waits for its recovery",
        "ids-taken" => "No free command id was drawn",
        "audit-full" => "The audit of changes of records is full",
        "row-unread" => "A row of the ledger does not read",
        "key-collision" => "The key names a row of another caller",
        "start-refused" => "The ledger refused the change",
        _ => "The change could not be applied",
    }
}

/// The seconds of `Retry-After` of an answer of `status` and `rule` where config gives `seconds`:
/// those seconds, at least 1, so a time of 0 never makes a client send again at once. A `429` with
/// no time known waits one day, and `audit-full` one tick of the checkpoints. No other answer
/// carries one.
pub fn retry_after(status: u16, rule: Option<&str>, seconds: Option<u64>) -> Option<u64> {
    match (status, rule, seconds) {
        (_, _, Some(seconds)) => Some(seconds.max(1)),
        (429, _, None) => Some(ONE_DAY),
        (_, Some("audit-full"), None) => Some(AUDIT_RETRY),
        _ => None,
    }
}

/// The detail of a `503` whose reason the caller cannot read.
const WAITS: &str = "The change did not go in, for a reason that can read a part of the configuration \
                     that this account cannot view. The log of the server has the reason. Send the \
                     change again later.";

/// The answer of a change of records of zone `zone`. A `500` that no row keeps, and `ids-taken`,
/// are defects of this server, so the log names each, with the rule and the zone, and never the
/// key, the body or `If-Match`.
///
/// `whole` says that the caller can view each part of the configuration. For another caller, an answer
/// with no rule and a defect of the server get fixed words, because they can name another zone: one zone
/// whose journal does not read holds each change of records back. The log has the reason.
pub fn response_of(answer: RecordChangeAnswer, zone: &zone::ZoneId, whole: bool) -> Response {
    match answer {
        RecordChangeAnswer::Stored(stored) => stored_response(stored),
        RecordChangeAnswer::KeyReused { body, .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response(),
        RecordChangeAnswer::Again {
            status,
            rule,
            detail,
            retry_after: seconds,
            command,
        } => {
            if rule == Some("ids-taken") {
                tracing::error!(%zone, rule, %detail, "a change of records found no free command id");
            }
            let detail = match rule {
                None if !whole => {
                    tracing::warn!(
                        zone = zone.as_str(),
                        detail = detail.as_str(),
                        "a change of records waits, and its account cannot read why"
                    );
                    String::from(WAITS)
                }
                _ => detail,
            };
            let token = rule.unwrap_or("unavailable");
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            let problem = RecordProblem::new(code, token, title_of(token), detail);
            let problem = match rule {
                Some(_) => problem.with_rule(),
                None => problem,
            };
            RecordProblem {
                command: command.map(|command| command.to_string()),
                retry_after: retry_after(status, rule, seconds),
                ..problem
            }
            .into_response()
        }
        RecordChangeAnswer::Internal { rule, detail } => {
            tracing::error!(%zone, rule, %detail, "a change of records answered with a defect of the server");
            let detail = match whole || detail == PANICKED {
                true => detail,
                false => String::from("The log of the server has the reason."),
            };
            RecordProblem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                rule,
                title_of(rule),
                detail,
            )
            .with_rule()
            .into_response()
        }
        RecordChangeAnswer::NotAllowed { missing } => {
            RecordProblem::not_permitted(&config::CommandError::NotAllowed { missing })
                .into_response()
        }
    }
}

/// A stored answer as its row keeps it: the status, the `ETag` where it has one, and the octets of
/// its body, a change as `application/json` and a problem as `application/problem+json`.
fn stored_response(stored: Stored) -> Response {
    let status = StatusCode::from_u16(stored.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let kind = match status {
        StatusCode::OK => "application/json",
        _ => "application/problem+json",
    };
    let mut answer = (status, [(header::CONTENT_TYPE, kind)], stored.body).into_response();
    if let Some(tag) = stored.etag.and_then(|tag| HeaderValue::from_str(&tag).ok()) {
        answer.headers_mut().insert(header::ETAG, tag);
    }
    answer
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
