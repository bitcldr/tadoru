//! The change of records through the API, `POST /api/zones/{id}/records` (ADR-095,
//! `09-authoritative-zones/07-zone-types.md`).
//!
//! A change states the records that the operator wants, in five lists, and the journal path of
//! the zone applies it, under a key that names it ([`config::ConfigManager::submit_record_change`]).
//! This module reads the request alone ([`request`]), before any lock, and gives each answer that
//! no row of the key keeps as a [`RecordProblem`]. A stored answer goes out as the row keeps it.

pub mod answer;
pub mod request;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

/// A problem of the record route that no row keeps (RFC 9457): a refusal of the request alone,
/// and an answer that says "send it again". It has the members of a problem that a row keeps, so
/// a client reads one shape for every refusal of the route: the rule where the problem is a rule of
/// the route, the command where the answer names one, and the line where one line caused it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordProblem {
    /// A stable identifier for the kind of failure, as a relative reference.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every failure of this kind.
    pub title: String,
    /// The HTTP status.
    pub status: u16,
    /// What went wrong with this request, cut at the last character boundary at or before octet
    /// 1,024.
    pub detail: String,
    /// The rule that the request breaks, where the problem is a rule of the route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The command that the answer names, such as the change that a zone owes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The list of the line that caused the problem: `add`, `remove`, `turn_off`, `turn_on` or
    /// `set_ttl`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// The index of that line in its list, in the order sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// The line, cut at the last character boundary at or before octet 200.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// The seconds of `Retry-After`, a header and no member.
    #[serde(skip)]
    pub retry_after: Option<u64>,
}

/// The most octets of the `detail` of a [`RecordProblem`]. A detail can quote the request, as the
/// error of the JSON reader quotes a string of the wrong type, and an answer stays small whatever
/// the body held (review of task 10, R10BA-006).
const DETAIL_OCTETS: usize = 1024;

impl RecordProblem {
    /// A problem of `status`, with the type of `token`, its `title` and the `detail` of this one,
    /// cut at the last character boundary at or before octet [`DETAIL_OCTETS`].
    pub fn new(status: StatusCode, token: &str, title: &str, detail: impl Into<String>) -> Self {
        let mut detail = detail.into();
        detail.truncate(detail.floor_char_boundary(DETAIL_OCTETS));
        Self {
            kind: format!("/problems/{token}"),
            title: title.to_owned(),
            status: status.as_u16(),
            detail,
            rule: None,
            command: None,
            list: None,
            index: None,
            excerpt: None,
            retry_after: None,
        }
    }

    /// A path or a header that the route cannot read: `400` `bad-request`.
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "The request cannot be read",
            detail,
        )
    }

    /// A body that the route cannot use: `400` `unreadable-body`.
    pub fn unreadable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "unreadable-body",
            "The body is not one this route can use",
            detail,
        )
    }

    /// This problem, with its type token as its rule.
    pub fn with_rule(self) -> Self {
        let rule = self.kind.trim_start_matches("/problems/").to_owned();
        Self {
            rule: Some(rule),
            ..self
        }
    }

    /// This problem, caused by line `index` of `list`, whose text was `excerpt`.
    pub fn with_line(self, list: &str, index: usize, excerpt: String) -> Self {
        Self {
            list: Some(list.to_owned()),
            index: Some(index),
            excerpt: Some(excerpt),
            ..self
        }
    }
}

impl IntoResponse for RecordProblem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after = self.retry_after;
        let body = serde_json::to_string(&self).unwrap_or_else(|_| {
            // Strings and numbers alone, so this does not fail; `expect` is denied outside tests.
            String::from(r#"{"type":"/problems/internal","title":"Internal error","status":500}"#)
        });
        let mut answer = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        if let Some(seconds) = retry_after {
            answer
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        answer
    }
}
