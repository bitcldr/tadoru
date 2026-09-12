//! What a failure looks like on the wire.
//!
//! `application/problem+json` (RFC 9457), carrying the setting and the line from a
//! [`ConfigError`] when there is one. A validation failure that reaches a person
//! through a web interface has to say which field, and a bare 400 cannot.
//!
//! See `docs/03-config-store-and-api/09-http-api.md`.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use config::{CommandError, ConfigError};
use serde::Serialize;

/// One failure, as RFC 9457 describes it.
///
/// `title` is the same for every failure of a kind, and `detail` is about this one. A
/// client matches on the first and shows the second.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Problem {
    /// A stable identifier for the kind of failure, as a relative reference.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every failure of this kind, for a client to match on.
    pub title: String,
    /// The HTTP status, repeated here so a stored problem document still says what it
    /// was answered with.
    pub status: u16,
    /// What went wrong with this request, in the words a person needs.
    pub detail: String,
    /// The file the failure is about. Absent for a failure about no file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The setting, as it is spelled in the file. This is the field a web
    /// interface puts the message next to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// The line. Present for a failure that came from parsing a file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// What is running now. Present on a conflict, and absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
}

impl Problem {
    /// A failure with nothing but a kind and a sentence.
    pub fn new(status: StatusCode, kind: &str, title: &str, detail: impl Into<String>) -> Self {
        Self {
            kind: format!("/problems/{kind}"),
            title: title.to_string(),
            status: status.as_u16(),
            detail: detail.into(),
            file: None,
            setting: None,
            line: None,
            current_revision: None,
        }
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not-found",
            "No such resource",
            detail,
        )
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "The request cannot be read",
            detail,
        )
    }

    /// A caller this server knows, asking for something their role does not
    /// allow. Not a 404: hiding that the resource exists would leave somebody
    /// looking for a typo instead of asking for the role they need.
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "That is not something this role may do",
            detail,
        )
    }

    /// A store that could not be read or written. Ours, not the caller's.
    pub fn storage(title: &str, error: impl std::fmt::Display) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            title,
            error.to_string(),
        )
    }

    /// A store failure, as the answer it deserves.
    ///
    /// `StoreError::Refused` is the caller asking the store to hold something it will
    /// not hold, such as a name another account has. That is a 409 and not a 500: a
    /// name collision reported as a server failure sends an operator looking for a
    /// broken database. Everything else here is this server's problem. Found by review.
    pub fn store(title: &str, error: &state::StoreError) -> Self {
        match error {
            state::StoreError::Refused { problem } => {
                Self::new(StatusCode::CONFLICT, "refused", title, problem.clone())
            }
            other => Self::storage(title, other),
        }
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "That part of the server is not running",
            detail,
        )
    }

    /// A configuration that will not do, with the setting and the line it names.
    pub fn invalid(error: &ConfigError) -> Self {
        Self {
            file: Some(error.file.display().to_string()),
            setting: error.setting.clone(),
            line: error.line,
            ..Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-configuration",
                "The configuration would not be valid",
                error.problem.clone(),
            )
        }
    }

    /// A name, a role or a display name the server will not carry.
    ///
    /// The account version of `invalid`. That one carries the file, the setting and
    /// the line, because a configuration failure is about a file. An account is not
    /// configuration (ADR-021), so there is no line to name and the detail is the
    /// whole of it.
    pub fn invalid_account(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-account",
            "That is not an account this server can carry",
            detail,
        )
    }

    /// A change written against a revision that is no longer current.
    pub fn conflict(current: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            current_revision: current,
            ..Self::new(
                StatusCode::CONFLICT,
                "stale-revision",
                "Something changed while you were looking",
                detail,
            )
        }
    }

    fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl From<&CommandError> for Problem {
    /// A failure from the write path, as the client sees it.
    ///
    /// The mapping is the point of this: a stale revision is a conflict a client
    /// can retry after reading again, a bad configuration is the caller's mistake
    /// and names the setting, and a storage failure is ours.
    fn from(error: &CommandError) -> Self {
        match error {
            CommandError::Invalid(inner) => Self::invalid(inner),
            CommandError::Stale { submitted, current } => Self::conflict(
                current.parse().ok(),
                format!(
                    "this change was written against revision {submitted}, and \
                     revision {current} is running. Read it again, or send no \
                     revision to mean whatever is current"
                ),
            ),
            // Not an error to the caller: the change they asked for is applied,
            // and this is the same answer their first attempt got.
            CommandError::AlreadyApplied(applied) => Self::new(
                StatusCode::OK,
                "already-applied",
                "That change was already applied",
                format!("it is revision {}", applied.revision),
            ),
            // A replay of a command that was refused, carrying the reason it was
            // refused. Not the status the first attempt got: the audit row records
            // why a command failed and not which status somebody was given, and
            // guessing the status back out of the reason is how an interface
            // starts lying. Review pushed both ways on this one. Answering 422
            // here is right for the common case, which is an invalid setting, and
            // wrong for a stale revision and for a storage failure. This says
            // "resolved, and refused" for all three.
            CommandError::AlreadyFailed { problem, .. } => Self::new(
                StatusCode::CONFLICT,
                "already-refused",
                "That change was already refused",
                problem.clone(),
            ),
            CommandError::Unfinished { state, .. } => Self::new(
                StatusCode::CONFLICT,
                "unfinished",
                "That change has not settled",
                format!(
                    "it is at {}, and recovery has not finished it",
                    state.label()
                ),
            ),
            CommandError::Storage(inner) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage",
                "Recording the change failed",
                inner.to_string(),
            ),
        }
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = self.status();
        let body = serde_json::to_string(&self).unwrap_or_else(|_| {
            // Serializing this type cannot fail: it is strings and numbers. The
            // fallback is here because the alternative is `expect`, which the
            // workspace lints deny outside tests.
            String::from(r#"{"type":"/problems/internal","title":"Internal error","status":500}"#)
        });
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response()
    }
}
