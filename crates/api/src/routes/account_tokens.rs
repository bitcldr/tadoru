//! The route that makes a token for another account.
//!
//! An administrator makes it with the own password, so an account with no password, such as that of a
//! script, can have a token. The token acts with the rights of its account at each request, and not with
//! those of the administrator. The store asks for the right again in the write.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::accounts::actor;
use super::code::Whence;
use super::proof::{self, Person};
use super::tokens::{Asked, Created, asked, new_token, shown_once};
use super::{Held, now_seconds};
use crate::guard::{Charge, Needs};
use crate::problem::Problem;
use crate::{ApiState, auth};
use tadoru_core::UnixSeconds;

#[cfg(test)]
#[path = "account_tokens_tests.rs"]
mod tests;

/// Make a token that acts for an account.
///
/// It needs `admin`, a session, and the current password of your own account, in `proof`. The token acts
/// with the rights of its account, not with yours. The account needs no password of its own, so a script
/// can have an account that nobody can log in to. The list of tokens names you as `made_by`. The token
/// works on when your password changes or your account goes, and it ends with the password of its own
/// account. A wrong password counts as a failed login. An API token cannot make one.
///
/// Role: `admin`.
#[utoipa::path(
    post,
    path = "/api/accounts/{account}/tokens",
    tag = "tokens",
    security(("session" = [])),
    params(
        ("account" = String, Path, description = "The id of the account that the token acts as", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(
        content = super::NewToken,
        description = "The current password of your own account, and a label and a number of days if you want them",
        example = json!({"label": "a script", "proof": {"password": "a long enough passphrase"}, "expires_in_days": 90}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a", "expires_at": 1796913404})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "`proof.password` is not the password of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed while the token was made, or you are no administrator any more, and no token was made. Or: the password is right, and your account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The caller has no `admin`. Or (`proof-needed`): no `proof`, with `setting` set to `proof`, or an API token asked"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such account"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The account is off (`account-off`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters, a number of days outside 1 to 3,650 (`invalid-expiry`), a field of the wrong type or a field that the body does not have. Or: a `code` that is no code (`invalid-code`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. Each count is a fixed window, and the answer says how long to wait. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or writing the token failed, or the stored password of your account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works. Or: the request took too long, and then the token can exist. The list of tokens shows it"),
    ),
)]
pub(super) async fn create_account_token(
    State(state): State<ApiState>,
    Path(account): Path<String>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    // The right comes first, so a caller with no `admin` learns nothing of the account.
    let caller =
        match auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    if let Err(problem) = proof::session_alone(&caller) {
        return problem.into_response();
    }
    let Asked { label, days, proof } = match asked(&headers, &body) {
        Ok(asked) => asked,
        Err(answer) => return answer,
    };
    let Person { proved, attempt } =
        match proof::proved(&state, &caller, whence, charge.clone(), proof).await {
            Ok(person) => person,
            Err(problem) => return problem.into_response(),
        };

    // One task writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let auth = Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let made = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let (token, created) = new_token(label, account, days);
            let clock = || UnixSeconds::new(now_seconds());
            let written = auth.put_token_for(&token, &proved, &by, clock)?;
            Ok::<_, state::StoreError>((written, token.account, created))
        })
        .await;

        let failed = "Writing the token failed";
        match made {
            Ok(Ok((state::TokenMade::Written, account, created))) => {
                attempt.succeeded();
                tracing::info!(
                    target: "api::routes",
                    user = caller.name.as_str(),
                    account = account.as_deref().unwrap_or_default(),
                    id = created.id.as_str(),
                    "an API token was created for an account"
                );
                shown_once(created)
            }
            // The password was right, so neither of these is a guess, and nothing counts.
            Ok(Ok((state::TokenMade::NotThere, ..))) => {
                Problem::not_found("there is no such account").into_response()
            }
            Ok(Ok((state::TokenMade::Off, ..))) => Problem::new(
                StatusCode::CONFLICT,
                "account-off",
                "That account is off",
                "turn the account on, and then make the token",
            )
            .into_response(),
            Ok(Ok((state::TokenMade::Refused(state::PasswordWrite::FactorOn), ..))) => {
                attempt.factor_on(&state).into_response()
            }
            Ok(Ok((state::TokenMade::Refused(state::PasswordWrite::CodeUsed), ..))) => {
                attempt.code_used(&state).into_response()
            }
            Ok(Ok((state::TokenMade::Refused(_), ..))) => proof::moved().into_response(),
            Ok(Err(error)) => Problem::store(failed, &error).into_response(),
            Err(error) => Problem::storage(failed, crate::problem::ended(&error)).into_response(),
        }
    };
    match proof::ended(auth::to_its_end(work).await) {
        Ok(answer) => answer,
        Err(problem) => problem.into_response(),
    }
}
