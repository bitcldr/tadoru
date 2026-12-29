//! What a caller shows beside the session before the server makes something that outlives it: the one
//! check of the person behind a session, for every route that needs it.
//!
//! The check here is slow, and the thing it stood on can change before the write. So it gives a
//! [`state::PersonProved`], and the write asks again for all of it in its own transaction.

use std::sync::Arc;

use axum::http::StatusCode;

use super::Held;
use super::code::{self, Judge, Judged, Refused, Takes, Whence};
use super::first_admin::Refusal;
use super::login::{
    busy_hashing, factor_refused, factor_unread, factor_unread_again, waiting_to_hash,
};
use crate::ApiState;
use crate::auth::{self, Caller, How, Reservation};
use crate::guard::Charge;
use crate::problem::Problem;

/// What you show again before a change that outlives your session: the current password of your own account. A
/// wrong one counts as a failed login. An account with a second factor needs a code too. The server checks a
/// proof that comes also where the change does not need it, and a proof that works once is used up then.
// Its `Debug` shows no password and no code.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// The current password of the account that you are logged in with, not the one of the account that you change.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String, example = "a long enough passphrase")]
    password: tadoru_core::Secret,
    /// The code of the second factor, where your account has one: the six digits that the app on your phone shows,
    /// or a recovery code. Each code works once, and a change that is refused does not use it up. An account with no
    /// second factor ignores it.
    #[serde(default, deserialize_with = "crate::secret_decode::optional_secret")]
    #[schema(value_type = Option<String>, nullable = false, example = "123 456")]
    code: Option<tadoru_core::Secret>,
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Proof(..)")
    }
}

/// The proof of a body, read before anything is checked.
pub(super) struct Read {
    password: tadoru_core::Secret,
    code: Option<tadoru_core::totp::LoginCode>,
    takes: Takes,
}

/// Read `proof` for a route that takes the codes of `takes`. A text that is no code, or one that the route does not
/// take, is refused here, so the refusal says nothing of an account and counts nowhere.
pub(super) fn read(proof: Proof, takes: Takes) -> Result<Read, Problem> {
    let password = proof.password;
    let code = code::read(proof.code, PROOF_FIELD)?;
    takes.accepts(code.as_ref(), PROOF_FIELD)?;
    Ok(Read {
        password,
        code,
        takes,
    })
}

/// A person who showed a right proof, before the write that it is for.
pub(super) struct Person {
    /// What the write takes.
    pub(super) proved: state::PersonProved,
    /// The place of the try in the counts. The route settles it by what the write found, and drops it where
    /// nothing says, so a try that made nothing clears no failure of before.
    pub(super) attempt: Attempt,
}

/// The try of a person whose password was right, until the write says what became of it.
pub(super) struct Attempt {
    place: Reservation,
    /// The right code, where the account has a second factor.
    code: Option<code::Counted>,
    whence: Whence,
    takes: Takes,
    /// The id and the name of the account.
    account: (String, String),
}

impl Attempt {
    /// The write is done.
    pub(super) fn succeeded(self) {
        self.place.succeeded();
        if let Some(code) = self.code {
            code.done();
        }
    }

    /// Another write used the code first.
    pub(super) fn code_used(self, state: &ApiState) -> Problem {
        let (id, name) = &self.account;
        match self.code {
            Some(code) => refused(
                state,
                code.used_before(),
                self.place,
                (id, name),
                (self.whence, self.takes),
            ),
            None => moved(),
        }
    }

    /// The write found a second factor that came on after the check, or could not read whether one is on. The answer
    /// and the count are those of a wrong password.
    pub(super) fn factor_on(self, state: &ApiState) -> Problem {
        let (id, name) = &self.account;
        factor_refused(name);
        wrong(state, self.place, (id, name))
    }
}

/// The proof of a request that can come without one, on its way through the write.
pub(super) struct Shown {
    /// What the write takes. It goes to the thread of the write, and the try stays here.
    pub(super) proved: Option<state::PersonProved>,
    attempt: Option<Attempt>,
}

impl Shown {
    /// The write is done.
    pub(super) fn succeeded(self) {
        if let Some(attempt) = self.attempt {
            attempt.succeeded();
        }
    }

    /// The answer where the write found no proof that stands, and did nothing. The log says who was refused.
    pub(super) fn refused(
        self,
        state: &ApiState,
        caller: &Caller,
        unproved: state::Unproved,
    ) -> Problem {
        match (unproved, self.attempt) {
            (state::Unproved::Ended, _) => super::sessions::unproved(),
            (state::Unproved::NoRight, _) => {
                caller.refused(state, "the role `admin`");
                Problem::forbidden("only an administrator changes the accounts and the groups")
            }
            (state::Unproved::FactorOn, Some(attempt)) => attempt.factor_on(state),
            (state::Unproved::CodeUsed, Some(attempt)) => attempt.code_used(state),
            (state::Unproved::Needed, _) => {
                caller.gave_no_proof(state);
                session_alone(caller).err().unwrap_or_else(needed)
            }
            // The password was right for the verifier it was checked against, so this is no guess.
            (state::Unproved::Moved | state::Unproved::FactorOn | state::Unproved::CodeUsed, _) => {
                moved()
            }
        }
    }
}

/// Check the proof of a request where one came. The write decides whether it needs one, so a wrong password is
/// refused here in any case.
pub(super) async fn shown(
    state: &ApiState,
    caller: &Caller,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    proof: Option<Proof>,
) -> Result<Shown, Problem> {
    let Some(proof) = proof else {
        return Ok(Shown {
            proved: None,
            attempt: None,
        });
    };
    let Person { proved, attempt } = self::proved(state, caller, whence, charge, proof).await?;
    Ok(Shown {
        proved: Some(proved),
        attempt: Some(attempt),
    })
}

/// Who stands behind a write of a request: the proof where one came, or the account and the credential, which the
/// write asks again. The host never does: its word is for the commands alone.
pub(super) fn vouch<'a>(
    proved: Option<&'a state::PersonProved>,
    asker: Option<&'a state::Asker>,
    clock: &'a dyn Fn() -> tadoru_core::UnixSeconds,
) -> state::Vouch<'a> {
    match (proved, asker) {
        (Some(proved), _) => state::Vouch::Person(proved, clock),
        (None, Some(asker)) => state::Vouch::Asker(asker, clock),
        (None, None) => state::Vouch::Nobody,
    }
}

/// The answer of a write that takes no proof, where the right or the credential of the caller went after the
/// check of the request. The write did nothing.
pub(super) fn went(state: &ApiState, caller: &Caller, unproved: state::Unproved) -> Problem {
    let shown = Shown {
        proved: None,
        attempt: None,
    };
    shown.refused(state, caller, unproved)
}

/// The 403 of a session that showed no proof where the request needs one.
pub(super) fn needed() -> Problem {
    Problem {
        setting: Some(String::from(PROOF_FIELD)),
        ..Problem::new(
            StatusCode::FORBIDDEN,
            "proof-needed",
            "This needs your password again",
            "send the current password of your own account as `password` in the object `proof` of a JSON body",
        )
    }
}

/// The 422 of a proof beside the current password, in a change of the own password.
pub(super) fn not_beside_current() -> Problem {
    Problem {
        setting: Some(String::from(PROOF_FIELD)),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "proof-not-taken",
            "A change of your own password takes no `proof`",
            "`current` is the proof here. Send the current password there alone. No password was checked",
        )
    }
}

/// Refuse a caller that is no session. A bearer token proves a program and no person, so a token that
/// somebody stole makes nothing that outlives it. The guard asks it before the body is read, and each handler
/// asks it again.
pub(crate) fn session_alone(caller: &Caller) -> Result<(), Problem> {
    if caller.how == How::Session {
        return Ok(());
    }
    Err(needs_a_person())
}

/// The 403 of an API token where the request needs a person.
pub(super) fn needs_a_person() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "proof-needed",
        "This needs a person who is logged in",
        "an API token cannot do this, even with the right password. Log in, and send the session cookie \
         with its forgery token",
    )
}

/// Check `proof` for the person behind `caller`, where a code of the phone and a recovery code are both good.
pub(super) async fn proved(
    state: &ApiState,
    caller: &Caller,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    proof: Proof,
) -> Result<Person, Problem> {
    session_alone(caller)?;
    proved_by(state, caller, whence, charge, read(proof, Takes::Either)?).await
}

/// Check the proof that was read for the person behind `caller`. A wrong password counts as a failed login does,
/// under the keys of a change of one's own password.
pub(super) async fn proved_by(
    state: &ApiState,
    caller: &Caller,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    Read {
        password,
        code,
        takes,
    }: Read,
) -> Result<Person, Problem> {
    session_alone(caller)?;
    let Some(credential) = caller.credential() else {
        return Err(moved());
    };
    let judge = Judge::new(state, code);

    // It checks before the wait for the hash and reserves after it, as a login does.
    let keys = auth::Key::of(
        auth::Class::Login,
        whence.client.0,
        &format!("account {}", caller.id),
    );
    state.attempts.check(&keys)?;
    let owner = caller.id.clone();
    let read = auth::read(state, move |store| {
        Ok::<_, state::StoreError>((store.account(&owner)?, factor_unread(store, &owner)))
    });
    let (account, unread) = match read.await? {
        Ok(read) => read,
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
    let held = Held::of(charge);
    let state = state.clone();
    let work = async move {
        let checked = {
            let (store, account) = (Arc::clone(&state.auth), account.clone());
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _held = held.begin();
                let checked = state::PasswordChecked::by_password(credential, &account, &password);
                (checked, factor_unread_again(&store, &account.id))
            })
            .await
        };
        let who = (account.id.as_str(), account.name.as_str());
        let (checked, late) = match checked {
            Ok((Ok(Some(checked)), late)) => (checked, late),
            Ok((Ok(None), _)) => return Err(wrong(&state, attempt, who)),
            // A verifier this build cannot read is damage and not a wrong password, the same as it is at login.
            Ok((Err(problem), _)) => {
                return Err(Refusal::Damaged(problem.to_string()).into_problem());
            }
            Err(error) => {
                return Err(Problem::storage(
                    "The password could not be checked",
                    crate::problem::ended(&error),
                ));
            }
        };
        match with_code(checked, unread || late, judge, &state, &account).await? {
            WithCode::Unread => {
                factor_refused(who.1);
                Err(wrong(&state, attempt, who))
            }
            WithCode::Refused(why) => Err(refused(&state, why, attempt, who, (whence, takes))),
            WithCode::Right(checked, code) => {
                let proved = state::PersonProved::of(*checked).ok_or_else(moved)?;
                Ok(Person {
                    proved,
                    attempt: Attempt {
                        place: attempt,
                        code,
                        whence,
                        takes,
                        account: (account.id, account.name),
                    },
                })
            }
        }
    };
    ended(auth::to_its_end(work).await)?
}

/// What a request did in its task ([`auth::to_its_end`]), or the answer to a task that did not end by itself.
pub(super) fn ended<T>(ran: Result<T, tokio::task::JoinError>) -> Result<T, Problem> {
    ran.map_err(|error| {
        Problem::storage(
            "The request did not come to its end",
            crate::problem::ended(&error),
        )
    })
}

/// What a right password is worth, with the code that came beside it.
pub(super) enum WithCode {
    /// The check for the write, and the right code in the count where the account has a second factor.
    Right(Box<state::PasswordChecked>, Option<code::Counted>),
    Refused(Refused),
    /// Whether a second factor is on does not read.
    Unread,
}

/// Judge the code beside the right password `checked` of `account`. `unread` is what the asks for the factor said.
pub(super) async fn with_code(
    checked: state::PasswordChecked,
    unread: bool,
    judge: Judge,
    state: &ApiState,
    account: &state::Account,
) -> Result<WithCode, Problem> {
    if unread {
        return Ok(WithCode::Unread);
    }
    Ok(match judge.judged(state, account).await? {
        Judged::NoFactor => WithCode::Right(Box::new(checked), None),
        // A code of another account cannot come from this judge.
        Judged::Right(right) => match checked.with_code(right.checked) {
            Some(checked) => WithCode::Right(Box::new(checked), Some(right.counted)),
            None => WithCode::Unread,
        },
        Judged::Refused(why) => WithCode::Refused(why),
        Judged::Unread => WithCode::Unread,
    })
}

/// The refusal of the code beside a right password, which names the proof, so a form shows it there and the session
/// stays.
pub(super) fn refused(
    state: &ApiState,
    why: Refused,
    attempt: Reservation,
    account: (&str, &str),
    (whence, takes): (Whence, Takes),
) -> Problem {
    why.answer(state, attempt, account, whence, (Some(PROOF_FIELD), takes))
}

/// The refusal of a guess at the password of `account`, its id and its name. The count of the account reads it as a
/// failed login.
fn wrong(state: &ApiState, attempt: Reservation, account: (&str, &str)) -> Problem {
    attempt.failed();
    auth::login_failed(state, Some(account));
    not_your_password()
}

/// The field of the body that the refusals of a proof name in `setting`, so a form shows the answer under it.
pub(super) const PROOF_FIELD: &str = "proof";

/// The 401 of a password that is not the one of the account.
fn not_your_password() -> Problem {
    Problem {
        setting: Some(String::from(PROOF_FIELD)),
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
