//! The reading of a change of records alone, before any lock (ADR-095 Decisions 2 to 4). Each
//! refusal here records nothing and gives the same answer each time, so no row keeps it.
//!
//! The checks run in a fixed order: the key, then `If-Match`, then the body. So a request with no
//! key is refused before its body becomes lines.

use axum::http::{HeaderMap, header};
use config::command::record_change::{
    CallerId, IdempotencyKey, MAX_KEY_OCTETS, MAX_PRECONDITION, Precondition, QuotaScope,
};
use tadoru_core::Role;

use super::RecordProblem;
use crate::auth;

/// The `Idempotency-Key` of a request: one field line of visible ASCII, 1 to 255 octets, taken as
/// it is sent, as the other routes of the API take it. A request needs one (ADR-095 Decision 4).
/// The key is never echoed in an answer, so no answer here quotes it.
pub fn key_of(headers: &HeaderMap) -> Result<IdempotencyKey, RecordProblem> {
    let mut lines = headers.get_all("idempotency-key").iter();
    let Some(line) = lines.next() else {
        return Err(RecordProblem::bad_request(
            "this route needs an Idempotency-Key: text of 1 to 255 octets that names the change, so \
             that a retry gets the first answer",
        ));
    };
    if lines.next().is_some() {
        return Err(RecordProblem::bad_request(
            "the request holds more than one Idempotency-Key, and the route takes one",
        ));
    }
    let Ok(text) = line.to_str() else {
        return Err(RecordProblem::bad_request(
            "the Idempotency-Key holds an octet outside visible ASCII",
        ));
    };
    IdempotencyKey::new(text).ok_or_else(|| {
        RecordProblem::bad_request(format!(
            "the Idempotency-Key holds {} octets, and the route takes 1 to {MAX_KEY_OCTETS}",
            text.len()
        ))
    })
}

/// The precondition of the `If-Match` of a request, or `None` where it sends none (ADR-095
/// Decision 4, ADR-160). A field line of an octet outside visible ASCII, a joined form past 1,024
/// octets, and a field that is neither `*` nor a list of entity tags are each a `400`. A list of no
/// tag is a precondition that holds for no version.
pub fn precondition_of(headers: &HeaderMap) -> Result<Option<Precondition>, RecordProblem> {
    let mut lines = Vec::new();
    for line in headers.get_all(header::IF_MATCH) {
        let Ok(text) = line.to_str() else {
            return Err(RecordProblem::bad_request(
                "If-Match holds an octet outside visible ASCII, and the versions of this server \
                 are hex",
            ));
        };
        lines.push(text);
    }
    if lines.is_empty() {
        return Ok(None);
    }
    if let Some(precondition) = Precondition::from_lines(&lines) {
        return Ok(Some(precondition));
    }
    let joined = lines.join(", ");
    let kept = joined.trim_matches(|letter| matches!(letter, ' ' | '\t'));
    Err(RecordProblem::bad_request(
        match kept.len() > MAX_PRECONDITION {
            true => format!(
                "If-Match holds {} octets in all its field lines, joined with \", \", and the route \
             takes {MAX_PRECONDITION} at most",
                kept.len()
            ),
            false => String::from(
                "If-Match has to be * or a list of entity tags, such as the ETag of GET \
             /api/zones/{id}/records",
            ),
        },
    ))
}

/// The caller id of `caller`, which never changes: the account id, or `uid:<n>` for a peer of the
/// socket (ADR-095 Decision 1). An account id that a row cannot keep is a defect of this server.
pub fn caller_of(caller: &auth::Caller) -> Result<CallerId, RecordProblem> {
    CallerId::new(caller.id.clone()).ok_or_else(|| {
        RecordProblem::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            "the id of the caller is no caller id that a row of a change of records keeps",
        )
    })
}

/// Which quotas a change of `caller` counts against: a caller of the socket and an account with
/// the role `admin` count against their own quotas alone, never against a zone or the server
/// (ADR-095 Decision 10).
pub fn scope_of(caller: &auth::Caller) -> QuotaScope {
    match (caller.how, caller.role) {
        (auth::How::Local, _) | (_, Role::Admin) => QuotaScope::CallerOnly,
        _ => QuotaScope::Shared,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
