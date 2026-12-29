//! The routes of `/api/setup`: the setup token of a first boot, which makes the first
//! administrator, and whether that is still open.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use super::login::{busy_hashing, waiting_to_hash};
use super::{AccountRole, Held, now_seconds};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::setup as setup_token;
use crate::{ApiState, auth};

/// What a first boot is asked for: the token, and who the first administrator is.
// Its `Debug` shows neither the token, nor the name, nor the password. The name is text of the
// caller, which can be a password typed into the wrong field.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Setup {
    /// The token from the file in the state root.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String)]
    pub token: tadoru_core::Secret,
    /// The name the first administrator will have: lower case letters, digits, and
    /// `-` `_` `.`, at most 64 characters.
    pub user: String,
    /// Their password, at least 12 characters. There are no rules about which
    /// characters: length is what makes a password hard to guess.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String)]
    pub password: tadoru_core::Secret,
}

impl std::fmt::Debug for Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Setup")
            .field("token", &"<redacted>")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Who somebody is, after they proved it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Identity {
    /// The account's immutable identifier, which is what a change to this account
    /// names.
    // Here because only an administrator reads the account list, so without it somebody
    // who is not one had no way to learn the identifier their own password change needs.
    // Found by review.
    pub id: String,
    /// The name that account logs in with.
    pub user: String,
    /// `admin`, `operator`, `viewer` or `limited`.
    pub role: AccountRole,
    /// Everything that the account can do, so a page hides what it cannot. The server judges each request
    /// by itself. Absent where no session started.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rights: Option<super::EffectiveRights>,
    /// Whether this server asks the account for a second factor and it has none. The session can then read
    /// itself, end itself and turn a second factor on, and `rights` is empty. Each other request that needs a caller
    /// answers 403 `enrollment-needed`. It is there where `rights` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub must_enroll: Option<bool>,
    /// The value a page echoes in the `x-csrf-token` header, for a session. A
    /// bearer token needs none, because a browser does not send one by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// When the session ends, in seconds since the Unix epoch: eight hours after the login. A read
    /// of the session does not move it. Absent where no session started.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UnixSeconds>,
    /// Only on the answer of a login of an account with a second factor: how many wrong codes came with the right
    /// password since the last good one, from anybody. If they are not yours, somebody has the password, so change
    /// it. The server keeps the count in memory, so a restart forgets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub wrong_codes_before: Option<u32>,
    /// Since when the second factor of the account is on, in seconds since the Unix epoch. Absent where none is on.
    /// Trust the answer of `GET /api/session`: a login leaves it out too where the server could not read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub second_factor_since: Option<UnixSeconds>,
    /// How many recovery codes of the account are not used yet. It is there where `second_factor_since` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub recovery_codes_left: Option<usize>,
}

/// Create the first administrator, once, with the setup token.
///
/// Open: no credentials, because the token is the credential and it works once.
#[utoipa::path(
    post,
    path = "/api/setup",
    tag = "session",
    security(),
    request_body(content = Setup, example = json!({"token": "aa11bb22cc33.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a", "user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "The first administrator now exists. An administrator of that name that nobody could log in as gets the password, and is on again if the account was off", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Not the setup token, or it is spent. Or: an administrator can log in by now, so a setup token that was good before does nothing. Or: an administrator has a link to a login provider, and this server cannot judge now whether a login there counts, so it takes no setup token. The words of the answer tell this last one from the others"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name this server will not carry, or a password too short to be one"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or hashing the password. The answer names no cause, and the log of the server says why"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "An account with that name already exists"),
    ),
)]
pub(super) async fn setup(
    State(state): State<ApiState>,
    crate::guard::Client(address, ..): crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::problem::SecretBody(asked): crate::problem::SecretBody<Setup>,
) -> axum::response::Response {
    let now = UnixSeconds::new(now_seconds());
    let presented = asked.token;
    let Some(token) = tadoru_core::Presented::parse(presented.expose()) else {
        return Problem::bad_request("that is not a setup token").into_response();
    };
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        address,
        &format!("setup {}", token.id),
    );
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };

    // The name is checked here, before anything is written, so a name this server
    // will not carry does not spend the token.
    let name = asked.user.trim().to_string();
    if tadoru_core::check_name(&name).is_err() {
        return name_refused().into_response();
    }
    if asked.password.expose().chars().count() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // The token is checked **before** anything is written. Writing the identity
    // first let anybody who reaches the socket send a token of their own invention
    // and have the name they chose become an administrator: the request answered
    // 401 and the role was already in `users.toml`. Found by review, and it was the
    // worst defect in this file.
    // Through the places of the reads, before the permit of the hash: the route is open, so a
    // stranger chooses how many of these arrive at once.
    let checked = {
        let id = token.id.clone();
        let secret = token.secret.clone();
        // The read holds the token of the body and can run past `accounts-busy`, so it keeps the
        // charge of the body too.
        let kept = charge
            .as_ref()
            .map(|axum::Extension(charge)| Arc::clone(charge));
        auth::read(&state, move |store| {
            let _kept = &kept;
            Ok(store.token(&id)?.is_some_and(|row| {
                row.kind == state::TokenKind::Setup
                    && row.usable_at(now)
                    && tadoru_core::token_matches(&secret, &row.verifier)
            }))
        })
        .await
    };
    match checked {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            attempt.failed();
            return refuse_setup().into_response();
        }
        // A stranger who holds no token reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
    }

    // The identity and the credential are one row and one transaction, so there is
    // no order to get right and nothing to leave half done. The earlier design wrote
    // the identity through the configuration write path and the verifier to the
    // store, and had to reason about which order left the safer wreckage.
    //
    // Hashing is deliberately slow, so it goes to a blocking thread, and it takes a
    // permit first: argon2id asks for 19 MiB a time, and a caller who can start any
    // number of them at once can take the machine's memory instead of guessing a
    // password. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let secret = asked.password;
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let held = Held::of(charge);
    let redeemed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // The check above is repeated here, because another request can have spent the token while this
        // one waited for its turn to hash. The write asks again whether it is spent and whether it ended.
        let Some(row) = auth.token(&token.id)? else {
            return Ok(Err(state::NotRedeemed::Unusable));
        };
        if row.kind != state::TokenKind::Setup
            || !row.usable_at(UnixSeconds::new(now_seconds()))
            || !tadoru_core::token_matches(&token.secret, &row.verifier)
        {
            return Ok(Err(state::NotRedeemed::Unusable));
        }
        let verifier = match tadoru_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };
        let redeemed = auth
            .redeem_setup_token(&row.id, &name, &verifier, address, || UnixSeconds::new(now_seconds()))
            .map_err(Refusal::from)?;
        // The file goes with the row, so the state root does not keep a secret that no longer
        // works. In the step that spent the token, so a client that goes away does not leave it.
        if redeemed.is_ok()
            && let Err(error) = setup_token::forget(&root, &auth)
        {
            tracing::warn!(target: "api::routes", %error, "the setup token was redeemed and its file stayed");
        }
        Ok(redeemed)
    })
    .await;

    match redeemed {
        Ok(Ok(Ok(set_up))) => {
            // Which of the two it was. A token redeemed under the name of an
            // administrator nobody could log in as sets a password on that account,
            // and reporting a creation for it says something untrue. Found by
            // review.
            match &set_up {
                state::SetUp::Created(account) => {
                    tracing::info!(target: "api::routes", user = %account.name, "the first administrator was created");
                }
                state::SetUp::Mended(account) => {
                    tracing::info!(
                        target: "api::routes",
                        user = %account.name,
                        "the setup token set the password of an administrator nobody could log in as"
                    );
                }
            }
            attempt.succeeded();
            let account = set_up.into_account();
            Json(Identity {
                id: account.id,
                user: account.name,
                role: AccountRole::from(account.role),
                rights: None,
                must_enroll: None,
                csrf: None,
                expires_at: None,
                wrong_codes_before: None,
                second_factor_since: None,
                recovery_codes_left: None,
            })
            .into_response()
        }
        Ok(Ok(Err(why))) => {
            attempt.failed();
            match why {
                state::NotRedeemed::Unusable => refuse_setup(),
                state::NotRedeemed::NotKnown => refuse_not_known(),
            }
            .into_response()
        }
        Ok(Err(refusal)) => unwritten_setup(refusal).into_response(),
        Err(error) => {
            tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written").into_response()
        }
    }
}

/// The answer to a refusal of `POST /api/setup`. A refusal the caller caused, such as a name
/// another account has, keeps its answer. Any other is a 500 with no cause in it.
fn unwritten_setup(refusal: Refusal) -> Problem {
    match refusal {
        Refusal::Store(error @ state::StoreError::Refused { .. }) => {
            Problem::store("The credential could not be written", &error)
        }
        Refusal::Store(error) => {
            tracing::error!(target: "api::routes", %error, "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written")
        }
        Refusal::Hashing(problem) => {
            tracing::error!(target: "api::routes", %problem, "the password of the first administrator could not be hashed");
            failed_setup("The password could not be hashed")
        }
        Refusal::Damaged(problem) => {
            tracing::error!(target: "api::routes", %problem, "a stored password verifier could not be read");
            failed_setup("The stored password could not be read")
        }
    }
}

/// A 500 of `POST /api/setup`, with no cause in it.
fn failed_setup(title: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        title,
        "the server could not finish the setup. The log of the server says why",
    )
}

/// Whether this server still needs its first administrator, and whether the setup token in the
/// state root still works. A token that expired is not usable, and a restart of the server writes
/// a new one.
///
/// Open: it needs no credential, and it ignores one that the request carries. The answer names
/// no token and no path.
#[utoipa::path(
    get,
    path = "/api/setup",
    tag = "session",
    security(),
    responses(
        (status = 200, body = setup_token::SetupState, description = "Where setup stands. `token_usable` is there while `needed` is true", examples(
            ("needed" = (summary = "Nobody can administer this server yet, and the token in the state root expired", value = json!({"needed": true, "token_usable": false}))),
            ("set_up" = (summary = "An administrator can log in", value = json!({"needed": false}))),
        )),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed. The answer names no cause, and the log of the server says why"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn setup_state(State(state): State<ApiState>) -> axum::response::Response {
    let root = state.config.roots().state.path.clone();
    let now = UnixSeconds::new(now_seconds());
    match auth::read(&state, move |store| setup_token::status(&root, store, now)).await {
        Ok(Ok(answer)) => Json(answer).into_response(),
        // A stranger reads this answer, so the cause goes to the log and not to the detail.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
        // The budget of the read ran out, which names no cause either.
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            problem.into_response()
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
    }
}

/// The 500 of `GET /api/setup`, with no cause in it.
fn unreadable_setup() -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The state of setup could not be read",
        "the store could not be read. The log of the server says why",
    )
}

/// The one answer every failed redemption gives.
fn refuse_setup() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know that token",
        "the setup token is the one in the state root, it works once, and it lasts \
         a day",
    )
}

/// The refusal of a token that is the right one, while an administrator can be there who logs in through a login
/// provider. Only somebody who holds the token reads it.
fn refuse_not_known() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not take the setup token now",
        "an administrator logs in through a login provider, and this server cannot judge that login now. If nobody can \
         log in, set a password on the host with `tadoru accounts password`",
    )
}

/// The longest label a token can carry.
///
/// Long enough for a sentence about what the token is for, and far short of what the
/// store refuses, so a caller sees 422 rather than a storage failure.
pub const LABEL_LENGTH: usize = 200;

/// The shortest password this server accepts.
///
/// Twelve, and no rules about which characters. Length is what makes a password
/// hard to guess, and a rule about punctuation mostly makes people write it down.
pub const PASSWORD_LENGTH: usize = 12;

/// The refusal of the name of a setup. It holds no part of the name: the words of the check quote
/// the name and the character that it refuses, and a name in this body can be the password, typed
/// into the wrong field.
fn name_refused() -> Problem {
    Problem::invalid_account(format!(
        "a name is 1 to {} characters of lower case letters, digits, and - _ . so that one \
         person cannot become two accounts. This answer repeats no part of the name",
        tadoru_core::account::NAME_LIMIT
    ))
}

/// Why the credential could not be written.
#[derive(Debug)]
pub(super) enum Refusal {
    Store(state::StoreError),
    Hashing(String),
    /// A stored verifier this build cannot read, which is a damaged row.
    Damaged(String),
}

impl Refusal {
    pub(super) fn into_problem(self) -> Problem {
        match self {
            Self::Store(error) => Problem::store("The credential could not be written", &error),
            Self::Hashing(problem) => Problem::storage("The password could not be hashed", problem),
            Self::Damaged(problem) => Problem::storage(
                "The stored password could not be read",
                format!(
                    "this account's password verifier is damaged, so no password can be \
                     checked against it: {problem}. An administrator can set a password \
                     for the account again"
                ),
            ),
        }
    }
}

impl From<state::StoreError> for Refusal {
    fn from(error: state::StoreError) -> Self {
        Self::Store(error)
    }
}

#[cfg(test)]
#[path = "first_admin_tests.rs"]
mod tests;
