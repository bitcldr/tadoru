//! The routes of `/api/tokens`: the API tokens of the caller, a new one, and a revoke.

use crate::guard::Needs;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tadoru_core::UnixSeconds;
use zeroize::Zeroizing;

use super::accounts::actor;
use super::code::Whence;
use super::proof::{self, Person, Proof};
use super::{Held, LABEL_LENGTH, now_seconds};
use crate::guard::{Charge, Wiped};
use crate::problem::Problem;
use crate::tsig_keys::ShownSecret;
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
    /// When it stops working, in seconds since the Unix epoch. Absent for a token with no end.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UnixSeconds>,
    /// About when it last proved its caller. The server writes it once an hour and at a stop, so after a
    /// crash it can be an hour too old. Absent for a token that never did.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub last_used_at: Option<UnixSeconds>,
    /// The administrator who made it. Absent for a token that its account made itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub made_by: Option<TokenMaker>,
}

/// The administrator who made a token for another account.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenMaker {
    /// The id of the account.
    pub id: String,
    /// Its name now. Absent where the account is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub name: Option<String>,
}

/// What a new token is asked for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewToken {
    /// What it is for, in your words, at most 200 characters. Shown in the list, so
    /// that revoking the right one does not need a guess.
    #[serde(default)]
    pub label: Option<String>,
    /// Required: a session alone cannot make a token, so a stolen cookie does not become a token that
    /// outlives the session.
    #[serde(default)]
    #[schema(required = true, nullable = false)]
    pub proof: Option<Proof>,
    /// After how many days the token stops working, from 1 to 3,650. Absent, it has no end.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 3650, nullable = false, example = 90)]
    pub expires_in_days: Option<i64>,
}

/// A new token, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Created {
    /// The public half, which is what the list shows and what revoking it names.
    pub id: String,
    /// The only copy that will ever exist. It is not stored and cannot be read
    /// again.
    #[serde(serialize_with = "whole")]
    #[schema(value_type = String)]
    pub token: ShownSecret,
    /// When it stops working, in seconds since the Unix epoch. Absent for a token with no end.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UnixSeconds>,
}

fn whole<S: serde::Serializer>(token: &ShownSecret, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(token.expose())
}

/// The room of the answer that shows a new token: the id, the token and the end.
const CREATED_ROOM: usize = 256;

/// The text of an answer that shows a secret once, in a wiped buffer of `room` that never grows. `None` where it
/// does not fit.
pub(super) fn rendered(answer: &impl Serialize, room: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(room));
    let reserved = buffer.capacity();
    let written = serde_json::to_writer(&mut *buffer, answer);
    (written.is_ok() && buffer.capacity() == reserved).then_some(buffer)
}

/// The answer with the text of [`rendered`]. hyper gets the buffer as the owner of the body, so it is wiped when
/// hyper drops the last handle of it.
pub(super) fn shown(buffer: Zeroizing<Vec<u8>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        axum::body::Body::from(axum::body::Bytes::from_owner(Wiped(buffer))),
    )
        .into_response()
}

/// The answer that shows a new token.
pub(super) fn shown_once(created: Created) -> Response {
    let text = rendered(&created, CREATED_ROOM);
    drop(created);
    let Some(text) = text else {
        // Not reachable: the room holds the largest answer, which a test holds.
        return Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Internal error",
            "the answer of the token did not fit its room. The token exists: read the list, revoke it \
             and make another one",
        )
        .into_response();
    };
    shown(text)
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

    match auth::read(&state, |store| store.listed_tokens()).await {
        Ok(Ok(tokens)) => {
            // Yours, unless you are an administrator. A token is a credential, so
            // the list of somebody else's is not an operator's business.
            let rows: Vec<TokenRow> = tokens
                .into_iter()
                .filter(|listed| listed.token.kind == state::TokenKind::Api)
                .filter(|listed| {
                    // By identifier. A name can be renamed, and a token belongs to
                    // the account rather than to whatever it is called today.
                    caller.administers()
                        || listed.token.account.as_deref() == Some(caller.id.as_str())
                })
                .map(|listed| TokenRow {
                    id: listed.token.id,
                    label: listed.token.label,
                    account: listed.token.account.unwrap_or_default(),
                    created_at: listed.token.created_at,
                    expires_at: listed.token.expires_at,
                    last_used_at: listed.last_used_at,
                    made_by: listed.made_by.map(|id| TokenMaker {
                        id,
                        name: listed.made_by_name,
                    }),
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
/// It needs a session and the current password of your account, in `proof`. A session alone does
/// not make one: a token can live with no end, and a session cookie that somebody stole must not become a
/// token of its own account that outlives the session. An API token cannot make another one, even
/// with the right password, so a script logs in first. A wrong
/// password counts as a failed login, as a wrong current password on a change of your own
/// password does.
///
/// Role: any role. The token acts as you, so it carries your role.
#[utoipa::path(
    post,
    path = "/api/tokens",
    tag = "tokens",
    security(("session" = [])),
    params(
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(
        content = NewToken,
        description = "The current password of your account, and a label and a number of days if you want them",
        example = json!({"label": "a dashboard", "proof": {"password": "a long enough passphrase"}}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed while the token was made, and no token was made. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "No body, or a body with no `proof` (`proof-needed`, with `setting` set to `proof`). Or an API token asked (`proof-needed`), even with the right password"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters, a number of days outside 1 to 3,650 (`invalid-expiry`), a field of the wrong type or a field that the body does not have. Or: a `code` that is no code (`invalid-code`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. Each count is a fixed window, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or writing the token failed, or the stored password of the account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works. Or: the request took too long, and then the token can exist. The list of tokens shows it"),
    ),
)]
pub(super) async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    // A token that acts as you can do no more than you can, so making one is
    // self-service rather than a configuration change. A viewer's token reads.
    let caller = match auth::writer(&state, &headers, whence.client, Needs::Own, now_seconds).await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = proof::session_alone(&caller) {
        return problem.into_response();
    }
    let asked = match asked(&headers, &body) {
        Ok(asked) => asked,
        Err(answer) => return answer,
    };
    let Person { proved, attempt } =
        match proof::proved(&state, &caller, whence, charge.clone(), asked.proof).await {
            Ok(person) => person,
            Err(problem) => return problem.into_response(),
        };

    // One task writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let auth = std::sync::Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let (label, days) = (asked.label, asked.days);
        let made = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let (token, created) = new_token(label, proved.account().to_string(), days);
            // Only while all that the proof stood on holds, so a token made with a password that changed
            // during the hash, or for a session that ended, does not outlive the change.
            let clock = || UnixSeconds::new(now_seconds());
            let written = auth.put_api_token(&token, &proved, &by, clock)?;
            Ok::<_, state::StoreError>((written, created))
        })
        .await;

        match made {
            Ok(Ok((state::PasswordWrite::Done, created))) => {
                attempt.succeeded();
                tracing::info!(target: "api::routes", user = %caller.name, id = %created.id, "an API token was created");
                shown_once(created)
            }
            // The password was right for the verifier it was checked against, so this is no guess.
            Ok(Ok((state::PasswordWrite::Moved, _))) => proof::moved().into_response(),
            Ok(Ok((state::PasswordWrite::FactorOn, _))) => {
                attempt.factor_on(&state).into_response()
            }
            Ok(Ok((state::PasswordWrite::CodeUsed, _))) => {
                attempt.code_used(&state).into_response()
            }
            Ok(Err(error)) => Problem::store("Writing the token failed", &error).into_response(),
            Err(error) => {
                Problem::storage("Writing the token failed", crate::problem::ended(&error))
                    .into_response()
            }
        }
    };
    match proof::ended(auth::to_its_end(work).await) {
        Ok(answer) => answer,
        Err(problem) => problem.into_response(),
    }
}

/// The most days until the end of a token.
const MOST_DAYS: i64 = 3650;

/// What the body of a new token asks for, once it is checked.
pub(super) struct Asked {
    pub(super) label: Option<String>,
    pub(super) days: Option<i64>,
    pub(super) proof: Proof,
}

/// Read the body of a new token, before any hash of a password.
pub(super) fn asked(headers: &HeaderMap, body: &[u8]) -> Result<Asked, Response> {
    // No body is a body with no password, and gets the same answer.
    if body.is_empty() {
        return Err(proof::needed().into_response());
    }
    let asked: NewToken =
        crate::problem::secret_json_of(headers, body).map_err(IntoResponse::into_response)?;
    let Some(proof) = asked.proof else {
        return Err(proof::needed().into_response());
    };
    // Checked here, because past this the store refuses it and the caller sees a failure
    // that reads like a broken database. A label is for a person to recognise a token by,
    // and this is far past what anybody types.
    if asked
        .label
        .as_ref()
        .is_some_and(|label| label.chars().count() > LABEL_LENGTH)
    {
        return Err(Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-label",
            "That label is too long",
            format!("a token's label is at most {LABEL_LENGTH} characters"),
        )
        .into_response());
    }
    if asked
        .expires_in_days
        .is_some_and(|days| !(1..=MOST_DAYS).contains(&days))
    {
        return Err(Problem {
            setting: Some(String::from("expires_in_days")),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-expiry",
                "That is not a time a token can last",
                format!("a token lasts from 1 to {MOST_DAYS} days, or has no end"),
            )
        }
        .into_response());
    }
    Ok(Asked {
        label: asked.label,
        days: asked.expires_in_days,
        proof,
    })
}

/// A new API token of `account`, as the store takes it and as its maker sees it once.
pub(super) fn new_token(
    label: Option<String>,
    account: String,
    days: Option<i64>,
) -> (state::Token, Created) {
    // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
    // is 32 random bytes, so guessing it is not the threat, and a slow hash would
    // cost every request that presents it.
    let (presented, whole) = tadoru_core::Presented::generate();
    let now = now_seconds();
    // With no end unless it was asked for. A token that expires breaks an automation at a moment
    // nobody chose.
    let expires_at = days.map(|days| UnixSeconds::new(now.saturating_add(days * 24 * 60 * 60)));
    let token = state::Token {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label,
        account: Some(account),
        created_at: UnixSeconds::new(now),
        expires_at,
        spent_at: None,
    };
    let created = Created {
        id: presented.id,
        token: ShownSecret::new(Zeroizing::new(whole.expose().to_string())),
        expires_at,
    };
    (token, created)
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
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran"),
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

    // The store asks again in its write, because the right can go in between.
    let Some(asker) = caller.asker() else {
        return Problem::forbidden("this takes an account").into_response();
    };
    let revoked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            auth.forget_token(&asker, &id, &by, &|| UnixSeconds::new(now_seconds()))
        })
        .await
    };
    match revoked {
        // One that is gone by now is what the caller asked for.
        Ok(Ok(state::TokenRevoked::Revoked | state::TokenRevoked::NotThere)) => {
            tracing::info!(target: "api::routes", user = %caller.name, %id, "an API token was revoked");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(state::TokenRevoked::NotTheirs)) => {
            caller.refused(&state, "the token of another account");
            Problem::forbidden("that token is somebody else's").into_response()
        }
        Ok(Ok(state::TokenRevoked::Unproved)) => super::sessions::unproved().into_response(),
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

#[cfg(all(test, debug_assertions))]
#[path = "resting_tokens_tests.rs"]
mod resting_tests;
