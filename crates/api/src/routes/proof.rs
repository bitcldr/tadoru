//! What a caller shows beside the session before the server makes something that outlives it: the one
//! check of the person behind a session, for every route that needs it.
//!
//! The check here is slow, and the thing it stood on can change before the write. So it gives a
//! [`state::PersonProved`], and the write asks again for all of it in its own transaction.

use std::sync::Arc;

use axum::http::StatusCode;

use super::Held;
use super::first_admin::Refusal;
use super::login::{busy_hashing, waiting_to_hash};
use crate::ApiState;
use crate::auth::{self, Caller, How, Reservation};
use crate::guard::{Charge, Client};
use crate::problem::Problem;

/// What a person shows.
pub(super) enum Proof {
    /// The password of the own account.
    Password { password: tadoru_core::Secret },
}

/// A person who showed a right proof, before the write that it is for.
pub(super) struct Person<'a> {
    /// What the write takes.
    pub(super) proved: state::PersonProved,
    /// The place of the try in the counts. The route settles it as a success where the write lands, and drops
    /// it where not, so a try that made nothing clears no failure of before.
    pub(super) attempt: Reservation<'a>,
}

/// Refuse a caller that is no session, before anything of the body is read. A bearer token proves a
/// program and no person, so a token that somebody stole makes nothing that outlives it.
pub(super) fn session_alone(caller: &Caller) -> Result<(), Problem> {
    if caller.how == How::Session {
        return Ok(());
    }
    Err(Problem::new(
        StatusCode::FORBIDDEN,
        "proof-needed",
        "This needs a person who is logged in",
        "an API token cannot do this, even with the right password. Log in, and send the session cookie \
         with its forgery token",
    ))
}

/// Check `proof` for the person behind `caller`. A wrong password counts as a failed login does, under
/// the keys of a change of one's own password.
pub(super) async fn proved<'a>(
    state: &'a ApiState,
    caller: &Caller,
    client: Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    proof: Proof,
) -> Result<Person<'a>, Problem> {
    session_alone(caller)?;
    let Some(credential) = caller.credential() else {
        return Err(moved());
    };
    let Proof::Password { password } = proof;

    // It checks before the wait for the hash and reserves after it, as a login does.
    let keys = auth::Key::of(
        auth::Class::Login,
        client.0,
        &format!("account {}", caller.id),
    );
    state.attempts.check(&keys)?;
    let owner = caller.id.clone();
    let account = match auth::read(state, move |store| store.account(&owner)).await? {
        Ok(account) => account,
        Err(error) => return Err(Problem::storage("The account could not be read", error)),
    };
    // The caller proved the account a moment ago, so an account that is gone, or that has no
    // password, changed in between. Nothing was guessed, so nothing counts.
    let Some(account) = account.filter(|account| account.verifier.is_some()) else {
        return Err(moved());
    };

    let Some(permit) = waiting_to_hash(state).await else {
        return Err(busy_hashing());
    };
    let attempt = state.attempts.allow(&keys)?;
    let (id, name) = (account.id.clone(), account.name.clone());
    let held = Held::of(charge);
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        state::PasswordChecked::by_password(credential, &account, &password)
    })
    .await;
    match checked {
        Ok(Ok(Some(checked))) => match state::PersonProved::of(checked) {
            Some(proved) => Ok(Person { proved, attempt }),
            None => Err(moved()),
        },
        // A guess at the password, which the count of the account reads as a failed login.
        Ok(Ok(None)) => {
            attempt.failed();
            auth::login_failed(state, Some((id.as_str(), name.as_str())));
            Err(not_your_password())
        }
        // A verifier this build cannot read is damage and not a wrong password, the same as it is at login.
        Ok(Err(problem)) => Err(Refusal::Damaged(problem.to_string()).into_problem()),
        Err(error) => Err(Problem::storage(
            "The password could not be checked",
            crate::problem::ended(&error),
        )),
    }
}

/// The field of the body that the refusals of a password name in `setting`, so a form shows the answer
/// under it.
pub(super) const PASSWORD_FIELD: &str = "password";

/// The 401 of a password that is not the one of the account.
fn not_your_password() -> Problem {
    Problem {
        setting: Some(String::from(PASSWORD_FIELD)),
        ..Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "That is not the password of your account",
            "this needs the current password of the account that you are logged in with",
        )
    }
}

/// The 401 where the proof was right and something that it stood on changed before the write.
pub(super) fn moved() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Your account changed during the request",
        "the account or the session is not as it was when the password was checked, so nothing was \
         written. Log in again and try again",
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "proof_tests.rs"]
mod tests;
