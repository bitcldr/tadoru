//! The routes of the sessions: the list, the end of one, and the end of those of an account.
//!
//! An account sees and ends its own sessions, and an administrator those of each account. A session or an
//! account of somebody else answers a caller who is no administrator as one that is not there. The store
//! asks for the right again in the write that ends a session.

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tadoru_core::UnixSeconds;

use super::accounts::actor;
use super::now_seconds;
use crate::guard::Needs;
use crate::problem::Problem;
use crate::{ApiState, auth};

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;

/// Which sessions `GET /api/sessions` lists.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionsPage {
    /// The id of an account, or `all`. Absent, the own account. Another account and `all` take `admin`.
    #[param(example = "all")]
    account: Option<String>,
}

/// Which sessions `DELETE /api/accounts/{account}/sessions` keeps.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(super) struct KeptSessions {
    /// `current` keeps the session of the request. It takes a session, not a bearer token.
    #[param(example = "current")]
    keep: Option<String>,
}

/// The sessions that count now.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionList {
    /// Newest first.
    pub sessions: Vec<SessionRow>,
}

/// One session. It has nothing that proves it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionRow {
    /// The public id, which the end of one session names.
    pub id: String,
    /// The account of the session, by identifier.
    pub account: String,
    /// When the login was, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
    /// When the session ends, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub expires_at: UnixSeconds,
    /// About when the session last proved its caller. The server writes it once an hour and at a stop, so
    /// after a crash it can be an hour too old.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub last_used_at: Option<UnixSeconds>,
    /// The address of the login, or `uid:` and the number on the socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// The first 200 characters of `User-Agent` at the login, printable ASCII alone. It is a hint for a
    /// person, from whoever logged in, and proves nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Whether this is the session of the request.
    pub current: bool,
}

/// The id of the session that proved `caller`, or `None` for a bearer token.
fn current(caller: &auth::Caller) -> Option<String> {
    match caller.credential() {
        Some(state::AccountCredential::Session(id)) => Some(id),
        _ => None,
    }
}

/// The answer where the credential of the caller ended while the request ran.
pub(super) fn unproved() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "That credential does not count any more",
        "log in again",
    )
}

/// The one answer to a session that the caller cannot end.
fn no_such_session() -> Problem {
    Problem::not_found("there is no such session")
}

/// The one answer to an account whose sessions the caller cannot see.
fn no_such_account() -> Problem {
    Problem::not_found("there is no such account")
}

/// The sessions that count now: your own, or with `admin` those of any account.
///
/// Role: your own, whatever your role. Another account and `all` take `admin`.
#[utoipa::path(
    get,
    path = "/api/sessions",
    tag = "sessions",
    params(SessionsPage),
    responses(
        (status = 200, body = SessionList, description = "The sessions that did not end, newest first", example = json!({"sessions": [{"id": "7a9282af6cc6", "account": "b470dfe3a6d01b92", "created_at": 1789137416, "expires_at": 1789166216, "last_used_at": 1789140000, "client": "192.0.2.10", "agent": "Mozilla/5.0", "current": true}]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A query that is not `account` alone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "`account=all` without `admin`"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such account, or it is another one and the caller has no `admin`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn read_sessions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<Query<SessionsPage>, QueryRejection>,
) -> Response {
    let caller = match auth::reader(&state, &headers, client, Needs::Own, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(Query(asked)) = asked else {
        return Problem::bad_request("the list is asked with `account`, once, or with nothing")
            .into_response();
    };
    let of = match asked.account.as_deref() {
        None => Some(caller.id.clone()),
        Some("all") if caller.administers() => None,
        Some("all") => {
            caller.refused(&state, "the sessions of every account");
            return Problem::forbidden("the sessions of every account take `admin`")
                .into_response();
        }
        Some(account) if account == caller.id => Some(caller.id.clone()),
        Some(account) if caller.administers() => {
            let asked = account.to_string();
            match auth::read(&state, move |store| store.account(&asked)).await {
                Ok(Ok(Some(found))) => Some(found.id),
                Ok(Ok(None)) => return no_such_account().into_response(),
                Ok(Err(error)) => {
                    return Problem::storage("The account could not be read", error)
                        .into_response();
                }
                Err(problem) => return problem.into_response(),
            }
        }
        // No read of the account, so neither the answer nor its time tells whether it is there.
        Some(_) => {
            caller.refused(&state, "the sessions of another account");
            return no_such_account().into_response();
        }
    };
    let now = UnixSeconds::new(now_seconds());
    match auth::read(&state, move |store| store.sessions(of.as_deref(), now)).await {
        Ok(Ok(sessions)) => {
            let current = current(&caller);
            let sessions = sessions
                .into_iter()
                .map(|session| SessionRow {
                    current: current.as_deref() == Some(session.id.as_str()),
                    id: session.id,
                    account: session.account,
                    created_at: session.created_at,
                    expires_at: session.expires_at,
                    last_used_at: session.last_used_at,
                    client: session.client,
                    agent: session.agent,
                })
                .collect();
            Json(SessionList { sessions }).into_response()
        }
        Ok(Err(error)) => Problem::storage("The sessions could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The caller of a route that ends sessions, and what the store asks of it again in its write.
async fn asker(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
) -> Result<(auth::Caller, state::Asker), Response> {
    let caller = auth::writer(state, headers, client, Needs::Own, now_seconds)
        .await
        .map_err(IntoResponse::into_response)?;
    let Some(credential) = caller.credential() else {
        return Err(Problem::forbidden("this takes an account").into_response());
    };
    let asker = state::Asker {
        account: caller.id.clone(),
        credential,
    };
    Ok((caller, asker))
}

/// The answer of an end of sessions, which ran on a blocking thread.
fn answered(
    state: &ApiState,
    caller: &auth::Caller,
    ended: Result<Result<state::SessionsEnded, state::StoreError>, tokio::task::JoinError>,
    missing: fn() -> Problem,
) -> Response {
    let failed = "The session could not be ended";
    match ended {
        Ok(Ok(state::SessionsEnded::Ended(sessions))) => {
            tracing::info!(target: "api::routes", user = caller.name.as_str(), sessions, "sessions were ended");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(state::SessionsEnded::NotThere)) => missing().into_response(),
        // The same answer. The log alone tells that the caller lacked the right.
        Ok(Ok(state::SessionsEnded::NotTheirs)) => {
            caller.refused(state, "the sessions of another account");
            missing().into_response()
        }
        Ok(Ok(state::SessionsEnded::Unproved)) => unproved().into_response(),
        Ok(Err(error)) => Problem::storage(failed, error).into_response(),
        Err(error) => Problem::storage(failed, crate::problem::ended(&error)).into_response(),
    }
}

/// End one session: your own, or with `admin` any one.
///
/// Role: your own, whatever your role, or anybody's with `admin`. The end of the own session is allowed,
/// and the next request with it gets 401.
#[utoipa::path(
    delete,
    path = "/api/sessions/{id}",
    tag = "sessions",
    params(
        ("id" = String, Path, description = "The public id of the session, as the list shows it", example = "7a9282af6cc6"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The session is over"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such session, or it is one of another account and the caller has no `admin`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn end_session(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    let (caller, asker) = match asker(&state, &headers, client).await {
        Ok(found) => found,
        Err(answer) => return answer,
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let by = actor(&caller);
    let ended = tokio::task::spawn_blocking(move || {
        auth.end_session(&asker, &id, &by, &|| UnixSeconds::new(now_seconds()))
    })
    .await;
    answered(&state, &caller, ended, no_such_session)
}

/// End the sessions of an account: your own, or with `admin` those of any account.
///
/// Role: your own, whatever your role, or anybody's with `admin`. With `keep=current`, the session of the
/// request stays.
#[utoipa::path(
    delete,
    path = "/api/accounts/{account}/sessions",
    tag = "sessions",
    params(
        ("account" = String, Path, description = "The id of the account", example = "b470dfe3a6d01b92"),
        KeptSessions,
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The sessions are over"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A query that is not `keep=current`, or `keep=current` with a bearer token"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such account, or it is another one and the caller has no `admin`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn end_account_sessions(
    State(state): State<ApiState>,
    Path(account): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<Query<KeptSessions>, QueryRejection>,
) -> Response {
    let (caller, asker) = match asker(&state, &headers, client).await {
        Ok(found) => found,
        Err(answer) => return answer,
    };
    let keep = match asked {
        Ok(Query(KeptSessions { keep: None })) => None,
        Ok(Query(KeptSessions { keep: Some(word) })) if word == "current" => {
            let Some(current) = current(&caller) else {
                return Problem::bad_request(
                    "`keep=current` takes a session, and this request has a bearer token",
                )
                .into_response();
            };
            Some(current)
        }
        _ => {
            return Problem::bad_request("the sessions are ended with `keep=current` or nothing")
                .into_response();
        }
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let by = actor(&caller);
    let ended = tokio::task::spawn_blocking(move || {
        let clock = || UnixSeconds::new(now_seconds());
        auth.end_sessions_of(&asker, &account, keep.as_deref(), &by, &clock)
    })
    .await;
    answered(&state, &caller, ended, no_such_account)
}
