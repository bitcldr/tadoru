//! The routes of `/api/tokens`: the API tokens of the caller, a new one, and a revoke.

use crate::guard::Needs;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use super::accounts::actor;
use super::first_admin::Refusal;
use super::login::{busy_hashing, waiting_to_hash};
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
// Its `Debug` shows no password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct NewToken {
    /// What it is for, in your words, at most 200 characters. Shown in the list, so
    /// that revoking the right one does not need a guess.
    #[serde(default)]
    pub label: Option<String>,
    /// The current password of your account. Required: a session or a token alone cannot make a
    /// token, so a stolen cookie does not become a token of its own account that outlives the
    /// session. A wrong one counts as a failed login.
    #[serde(default)]
    #[schema(required = true, nullable = false, example = "alice long passphrase")]
    pub password: Option<String>,
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewToken")
            .field("label", &self.label)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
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
    let caller = match auth::reader(&state, &headers, client, Needs::Own, now_seconds).await {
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
                    caller.administers() || token.account.as_deref() == Some(caller.id.as_str())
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
/// It needs the current password of your account, as `password`. A session or a token alone does
/// not make one: a token never expires, and a session cookie that somebody stole must not become a
/// token of its own account that outlives the session. A stolen cookie of an admin can still make
/// an account, or set the password of another, and then make a token as that account. A wrong
/// password counts as a failed login, as a wrong current password on a change of your own
/// password does.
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
        content = NewToken,
        description = "The current password of your account, and a label if you want one",
        example = json!({"label": "a dashboard", "password": "alice long passphrase"}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No body, or a body with no `password` (`password-needed`, with `setting` set to `password`), or a body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "`password` is not the password of your account, which counts as a failed login, with `setting` set to `password`. Or: your account changed while the token was made, and no token was made"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters, or a field of the wrong type"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or writing the token failed, or the stored password of the account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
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
    let caller = match auth::writer(&state, &headers, client, Needs::Own, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // No body is a body with no password, and gets the same answer.
    if body.is_empty() {
        return password_needed().into_response();
    }
    let asked: NewToken = match crate::problem::secret_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let Some(password) = asked.password else {
        return password_needed().into_response();
    };
    let label = asked.label;
    // Checked here, because past this the store refuses it and the caller sees a failure
    // that reads like a broken database. A label is for a person to recognise a token by,
    // and this is far past what anybody types.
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

    // Guessing the password here is guessing a password, so it counts as a login does, under the
    // keys of a change of one's own password. It checks before the wait for the hash and reserves
    // after it, as a login does.
    let keys = auth::Key::of(
        auth::Class::Login,
        client.0,
        &format!("account {}", caller.id),
    );
    if let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }
    let owner = caller.id.clone();
    let account = match auth::read(&state, move |store| store.account(&owner)).await {
        Ok(Ok(account)) => account,
        Ok(Err(error)) => {
            return Problem::storage("The account could not be read", error).into_response();
        }
        Err(problem) => return problem.into_response(),
    };
    // The caller proved the account a moment ago, so an account that is gone, or that has no
    // password, changed in between. Nothing was guessed, so nothing counts.
    let Some((id, name, verifier, mark)) = account.and_then(|account| {
        let verifier = account.verifier?;
        Some((account.id, account.name, verifier, account.mark))
    }) else {
        return account_moved().into_response();
    };

    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let by = actor(&caller);
    let owner = id.clone();
    let password = tadoru_core::Secret::new(password);
    let held = Held::of(charge);
    let made = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // A verifier this build cannot read is damage and not a wrong password, the same as it
        // is at login.
        match tadoru_core::verify_password(&password, &verifier) {
            Ok(true) => {}
            Ok(false) => return Ok(Minted::WrongPassword),
            Err(problem) => return Err(Refusal::Damaged(problem.to_string())),
        }

        // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
        // is 32 random bytes, so guessing it is not the threat, and a slow hash would
        // cost every request that presents it.
        let (presented, whole) = tadoru_core::Presented::generate();
        let now = UnixSeconds::new(now_seconds());
        let token = state::Token {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label,
            account: Some(owner),
            created_at: now,
            // Deliberately none. A token that expires breaks an automation at a moment
            // nobody chose, so rotation is an operator's decision. A new password of the
            // account ends it.
            expires_at: None,
            spent_at: None,
        };
        // Only while the account is the one checked above, so a token made with a password that
        // changed during the hash, or for an account that went off, does not outlive the change.
        if !auth.put_api_token(&token, &mark, &by, now)? {
            return Ok(Minted::Moved);
        }
        Ok(Minted::Made(Created {
            id: presented.id,
            token: whole.expose().to_string(),
        }))
    })
    .await;

    match made {
        Ok(Ok(Minted::Made(created))) => {
            attempt.succeeded();
            tracing::info!(target: "api::routes", user = %caller.name, id = %created.id, "an API token was created");
            Json(created).into_response()
        }
        // A guess at the password, which the count of the account reads as a failed login.
        Ok(Ok(Minted::WrongPassword)) => {
            attempt.failed();
            crate::auth::login_failed(&state, Some((id.as_str(), name.as_str())));
            not_your_password().into_response()
        }
        // The password was right for the verifier it was checked against, so this is no guess.
        Ok(Ok(Minted::Moved)) => {
            drop(attempt);
            account_moved().into_response()
        }
        Ok(Err(Refusal::Store(error))) => {
            Problem::store("Writing the token failed", &error).into_response()
        }
        Ok(Err(refusal)) => refusal.into_problem().into_response(),
        Err(error) => Problem::storage("Writing the token failed", crate::problem::ended(&error))
            .into_response(),
    }
}

/// What became of a new token, beside the refusals of the store.
enum Minted {
    /// The token, to show this once.
    Made(Created),
    /// The password is not the one of the account.
    WrongPassword,
    /// The password of the account changed, or the account went, while the password was checked.
    Moved,
}

/// The 400 of a new token with no password. `setting` names the field, so a form shows the
/// answer under it.
fn password_needed() -> Problem {
    Problem {
        setting: Some(String::from(PASSWORD_FIELD)),
        ..Problem::new(
            StatusCode::BAD_REQUEST,
            "password-needed",
            "A new token needs your password",
            "send the current password of your account as `password` in a JSON body",
        )
    }
}

/// The 401 of a new token whose password is not the one of the account. `setting` names the
/// field, so a form shows the answer under it.
fn not_your_password() -> Problem {
    Problem {
        setting: Some(String::from(PASSWORD_FIELD)),
        ..Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "That is not the password of your account",
            "a new token needs the current password of the account that it acts as",
        )
    }
}

/// The field of the body that the two refusals of a password name in `setting`.
const PASSWORD_FIELD: &str = "password";

/// The 401 of a new token whose account changed while it was made.
fn account_moved() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Your account changed while the token was made",
        "the account is not as it was when its password was checked, so no token was made. Log in \
         again and make the token again",
    )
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
    let caller = match auth::writer(&state, &headers, client, Needs::Own, now_seconds).await {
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
    if !caller.administers() && token.account.as_deref() != Some(caller.id.as_str()) {
        caller.refused(&state, "the token of another account");
        return Problem::forbidden("that token is somebody else's").into_response();
    }

    let revoked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            auth.forget_token(&id, &by, UnixSeconds::new(now_seconds()))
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

#[cfg(test)]
#[path = "tokens_tests.rs"]
mod tests;
