//! A second factor that the server asks for: whom it asks, and how far a session gets that has none.
//!
//! The rule is asked of each request again, and no row of the store keeps its answer. A session of an account whose
//! factor is on needs no mark: no login starts one without a code, and the change that turns a factor on ends
//! every other session of the account.

use axum::http::StatusCode;
use settings::sign_in::SecondFactor;
use tadoru_core::rights::Rights;

use super::Caller;
use crate::ApiState;
use crate::problem::Problem;

/// The caller that a request proved, and how far that caller gets. It has no `Debug`, because a session holds its
/// forgery token.
pub(crate) enum Proven {
    /// With each right of the account, and with the row of the session where one proved the caller.
    Whole(Caller, Option<state::Session>),
    /// A session of an account that has to turn a second factor on first. The caller has no right.
    MustEnroll(Caller, state::Session),
    /// The server asks this account for a second factor and cannot read whether it has one. The log has the cause,
    /// and this is the answer.
    FactorUnread(Problem),
}

impl Proven {
    /// What `caller`, whom `session` or else an API token proved, is under the setting of now. `factor` is of the
    /// read that gave the rights, and so is `outside`: whether the session is of a login at a provider.
    pub(super) fn of(
        state: &ApiState,
        caller: Caller,
        session: Option<state::Session>,
        factor: state::Factor,
        outside: bool,
    ) -> Self {
        // The rule is for logins. A token was made by a person who got through one.
        let Some(session) = session else {
            return Self::Whole(caller, None);
        };
        // The provider asks for its own second factor, and this server cannot see whether it did.
        if outside || !asks(state, &caller.rights) {
            return Self::Whole(caller, Some(session));
        }
        match factor {
            state::Factor::On => Self::Whole(caller, Some(session)),
            state::Factor::Off => {
                let caller = Caller {
                    rights: Rights::default(),
                    ..caller
                };
                Self::MustEnroll(caller, session)
            }
            // The account can have a factor and it can have none, so it is neither of the two.
            state::Factor::Unread(error) => Self::FactorUnread(unread(state, &caller, &error)),
        }
    }

    /// The caller, where the route is for one that got this far: `enrolls` is `guard::Route::enrolls` of its row.
    pub(crate) fn through(
        self,
        state: &ApiState,
        enrolls: bool,
    ) -> Result<(Caller, Option<state::Session>), Problem> {
        match self {
            Self::Whole(caller, session) => Ok((caller, session)),
            Self::MustEnroll(caller, session) if enrolls => Ok((caller, Some(session))),
            Self::MustEnroll(caller, _) => {
                state.attempts.refusals.enrolls_first(&caller);
                Err(needed())
            }
            Self::FactorUnread(problem) => Err(problem),
        }
    }

    /// The caller of a test that is whole.
    #[cfg(test)]
    pub(crate) fn whole(self) -> Caller {
        match self {
            Self::Whole(caller, _) => caller,
            Self::MustEnroll(..) => panic!("the caller has to enroll"),
            Self::FactorUnread(problem) => panic!("{problem:?}"),
        }
    }
}

/// Whether the server asks a session of an account with these rights for a second factor.
pub(crate) fn asks(state: &ApiState, rights: &Rights) -> bool {
    match state.live.snapshot().sign_in.settings().second_factor() {
        SecondFactor::Off => false,
        SecondFactor::Admins => rights.is_admin(),
        SecondFactor::All => true,
    }
}

/// What a session hears that has to turn a second factor on first. It is the same for each request.
pub(crate) const NEEDED: &str = "this server asks this account for a second factor, and it has none. Until one is on, \
                                 this session can read itself, end itself and turn a second factor on";

/// The answer to a session that has to turn a second factor on first. It names no setting and no right.
pub(crate) fn needed() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "enrollment-needed",
        "This account needs a second factor",
        NEEDED,
    )
}

/// The answer where the server cannot read whether the account of `caller` has a second factor. The words are those
/// of rights that do not read, and the line of the log names the table.
fn unread(state: &ApiState, caller: &Caller, error: &state::StoreError) -> Problem {
    let place = "whether a second factor is on does not read";
    if let Some(left_out) = state.attempts.refusals.place(&caller.id, place) {
        // Any other error can hold the words of the store about a query, so its line says that alone.
        let row = match error {
            state::StoreError::Unreadable { id, .. } => id.as_str(),
            _ => "the store gave no answer",
        };
        tracing::error!(
            account = caller.id,
            table = "second_factors",
            row,
            left_out,
            "the server asks an account for a second factor and cannot read whether one is on, so its request is refused"
        );
    }
    super::unread_account()
}
