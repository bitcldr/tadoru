//! The routes of `/api/tokens`: the API tokens of the caller, a new one, and a revoke.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use super::accounts::actor;
use super::{Held, LABEL_LENGTH, now_seconds};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::{ApiState, auth};

/// A token, as the list shows it. Never the token itself.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenRow {
    /// The public half of the token, which is what a log records and what revoking
    /// one names. Never the secret half.
    pub id: String,
    /// What it is for, in the words whoever made it used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Which account it acts as, by identifier.
    pub account: String,
    /// When it was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
}

/// What a new token is asked for.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct NewToken {
    /// What it is for, in your words, at most 200 characters. Shown in the list, so
    /// that revoking the right one does not need a guess.
    pub label: Option<String>,
}

/// A new token, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Created {
    /// The public half, which is what the list shows and what revoking it names.
    pub id: String,
    /// The only copy that will ever exist. It is not stored and cannot be read
    /// again.
    pub token: String,
}

/// The tokens that act for you.
///
/// Role: any role for your own, and `admin` to see everybody's.
#[utoipa::path(
    get,
    path = "/api/tokens",
    tag = "tokens",
    responses(
        (status = 200, body = Vec<TokenRow>, description = "Your tokens, or every account's for an administrator, newest first", example = json!([{"id": "7a9282af6cc6", "label": "a dashboard", "account": "b470dfe3a6d01b92", "created_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn list_tokens(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, |store| store.tokens()).await {
        Ok(Ok(tokens)) => {
            // Yours, unless you are an administrator. A token is a credential, so
            // the list of somebody else's is not an operator's business.
            let rows: Vec<TokenRow> = tokens
                .into_iter()
                .filter(|token| token.kind == state::TokenKind::Api)
                .filter(|token| {
                    // By identifier. A name can be renamed, and a token belongs to
                    // the account rather than to whatever it is called today.
                    caller.role.may_manage_accounts()
                        || token.account.as_deref() == Some(caller.id.as_str())
                })
                .map(|token| TokenRow {
                    id: token.id,
                    label: token.label,
                    account: token.account.unwrap_or_default(),
                    created_at: token.created_at,
                })
                .collect();
            Json(rows).into_response()
        }
        Ok(Err(error)) => Problem::storage("The tokens could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make a token that acts for you.
///
/// Role: any role. The token acts as you, so it carries your role.
#[utoipa::path(
    post,
    path = "/api/tokens",
    tag = "tokens",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Option<NewToken>,
        description = "A label, or no body at all for a token with none",
        example = json!({"label": "a dashboard"}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a"})),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Writing the token failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A token that acts as you can do no more than you can, so making one is
    // self-service rather than a configuration change. A viewer's token reads.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // A body at all is optional here: a token with no label is a token. A body that is
    // there and unreadable is refused with a problem document rather than ignored, which
    // is what the optional extractor did. Found by review.
    let label = if body.is_empty() {
        None
    } else {
        match crate::problem::json_of::<NewToken>(&headers, &body) {
            Ok(asked) => asked.label,
            Err(problem) => return problem.into_response(),
        }
    };
    // Checked here, because past this the store refuses it and the caller sees a failure
    // that reads like a broken database. A label is for a person to recognise a token by,
    // and this is far past what anybody types. Found by review.
    if let Some(label) = &label
        && label.chars().count() > LABEL_LENGTH
    {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-label",
            "That label is too long",
            format!("a token's label is at most {LABEL_LENGTH} characters"),
        )
        .into_response();
    }

    // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
    // is 32 random bytes, so guessing it is not the threat, and a slow hash would
    // cost every request that presents it.
    let (presented, whole) = tadoru_core::Presented::generate();
    let token = state::Token {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label,
        account: Some(caller.id.clone()),
        created_at: UnixSeconds::new(now_seconds()),
        // Deliberately none. A token that expires breaks an automation at a moment
        // nobody chose, so rotation is an operator's decision.
        expires_at: None,
        spent_at: None,
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let written = {
        let token = token.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            auth.put_token(&token, Some(&by), UnixSeconds::new(now_seconds()))
        })
        .await
    };
    match written {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return Problem::store("Writing the token failed", &error).into_response();
        }
        Err(error) => {
            return Problem::storage("Writing the token failed", crate::problem::ended(&error))
                .into_response();
        }
    }

    tracing::info!(target: "api::routes", user = %caller.name, id = %presented.id, "an API token was created");
    Json(Created {
        id: presented.id,
        token: whole.expose().to_string(),
    })
    .into_response()
}

/// Revoke a token.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    delete,
    path = "/api/tokens/{token}",
    tag = "tokens",
    params(
        ("token" = String, Path, description = "The token's identifier, which is the part before the dot. Not the token itself", example = "7a9282af6cc6"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "It is gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's token, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such token"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn revoke_token(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Self-service, with the ownership check below. Revoking your own token is not
    // a configuration change, and somebody else's is refused whatever the role
    // says, unless it is an administrator.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked = id.clone();
    let token = match auth::read(&state, move |store| store.token(&asked)).await {
        Ok(Ok(Some(token))) => token,
        Ok(Ok(None)) => return Problem::not_found("there is no such token").into_response(),
        Ok(Err(error)) => {
            return Problem::storage("The token could not be read", error).into_response();
        }
        Err(problem) => return problem.into_response(),
    };
    if token.kind != state::TokenKind::Api {
        return Problem::not_found("there is no such token").into_response();
    }
    // Yours, or anybody's if you are an administrator.
    if !caller.role.may_manage_accounts() && token.account.as_deref() != Some(caller.id.as_str()) {
        return Problem::forbidden("that token is somebody else's").into_response();
    }

    let revoked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            auth.forget_token(&id, Some(&by), UnixSeconds::new(now_seconds()))
        })
        .await
    };
    match revoked {
        Ok(Ok(_)) => {
            tracing::info!(target: "api::routes", user = %caller.name, %id, "an API token was revoked");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(error)) => Problem::storage("The token could not be revoked", error).into_response(),
        Err(error) => Problem::storage(
            "The token could not be revoked",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The one answer every failed redemption gives.
pub(super) fn refuse_setup() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know that token",
        "the setup token is the one in the state root, it works once, and it lasts \
         a day",
    )
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
mod tests;
