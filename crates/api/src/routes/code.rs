//! The code of the second factor, in each route that takes a password: how it is read, how it is judged, and
//! what each refusal says and counts.
//!
//! A code is judged only after the right password. So a person who does not have the password gets one answer, and
//! learns nothing of a factor. What the judge finds right is used up by the write that it is for, and by no other.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::http::StatusCode;
use state::{Account, AccountMark, AuthStore, CodeChecked, CodeVerdict, SealKey};
use tadoru_core::totp::LoginCode;
use tadoru_core::{Clock, ClockGate, UnixSeconds};

use super::now_seconds;
use crate::ApiState;
use crate::auth::codes::{Codes, Place};
use crate::auth::{self, Attempts, Reservation};
use crate::problem::Problem;

/// The code in the field `code` of a body. A text that is no code is refused here, before anything is read, so
/// the refusal says nothing of an account and counts nowhere.
pub(super) fn read(text: Option<String>) -> Result<Option<LoginCode>, Problem> {
    let Some(text) = text.map(tadoru_core::Secret::new) else {
        return Ok(None);
    };
    LoginCode::parse(text.expose())
        .map(Some)
        .ok_or_else(|| Problem {
            setting: Some(String::from("code")),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-code",
                "That is no code",
                "a code has the six digits that the app on your phone shows, or the 16 characters of a recovery code",
            )
        })
}

/// What a code is judged with, on the thread of the hash or of the write.
pub(super) struct Judge {
    attempts: Arc<Attempts>,
    store: Arc<AuthStore>,
    key: Option<Arc<SealKey>>,
    clock: Option<Arc<ClockGate>>,
    code: Option<LoginCode>,
}

/// What the judge says of a person whose password was right.
pub(super) enum Judged {
    /// The account has no factor that is on. A code that came is ignored.
    NoFactor,
    Right(Right),
    Refused(Refused),
    /// The store does not say whether a factor is on, so it counts as on, and the answer is the one of a wrong
    /// password.
    Unread,
}

/// A right code.
pub(super) struct Right {
    /// What the write takes.
    pub(super) checked: CodeChecked,
    pub(super) counted: Counted,
}

/// A right code in the count, until its write says what became of it. Where nothing says, it counts as nothing.
pub(super) struct Counted {
    /// `None` for a recovery code.
    place: Option<Place>,
    codes: Arc<Codes>,
    account: String,
    mark: AccountMark,
}

/// Why the right password was not enough.
pub(super) enum Refused {
    NoCode,
    ClockWrong,
    TooMany(Duration),
    WrongPhone,
    WrongRecovery,
}

impl Judge {
    pub(super) fn new(state: &ApiState, code: Option<LoginCode>) -> Self {
        Self {
            attempts: Arc::clone(&state.attempts),
            store: Arc::clone(&state.auth),
            key: state.seal_key.as_ref().and_then(crate::SealKeyNow::get),
            clock: state.clock.clone(),
            code,
        }
    }

    /// Judge the code for `account`, as it was when its password was checked. It reads the store, so it belongs on a
    /// blocking thread. A code of the phone takes its place in the count before it is looked at.
    pub(super) fn judge(&self, account: &Account) -> Judged {
        let unread = |error| {
            tracing::error!(target: "api::routes", user = account.name, %error, "the second factor of an account could not be read, so its code is refused");
            Judged::Unread
        };
        match self.store.factor_is_on(&account.id) {
            Ok(true) => {}
            Ok(false) => return Judged::NoFactor,
            Err(error) => return unread(error),
        }
        let named = (account.id.as_str(), account.name.as_str());
        // A check that nothing settled can owe the alarm.
        auth::codes_guessed(&self.attempts, &self.store, named);
        let Some(code) = &self.code else {
            return Judged::Refused(Refused::NoCode);
        };
        let mut place = match code {
            LoginCode::Recovery(_) => None,
            LoginCode::Totp(_) => {
                let wrong_clock = self.clock.as_ref().is_some_and(|gate| {
                    gate.clock(SystemTime::now(), Instant::now()) == Clock::Wrong
                });
                if wrong_clock {
                    return Judged::Refused(Refused::ClockWrong);
                }
                match self
                    .attempts
                    .codes
                    .begin(&account.id, &account.mark, Instant::now())
                {
                    Ok(place) => Some(place),
                    Err(wait) => return Judged::Refused(Refused::TooMany(wait)),
                }
            }
        };
        let now = UnixSeconds::new(now_seconds());
        let verdict = self
            .store
            .check_code(&account.id, code, self.key.as_deref(), now);
        let checked = match verdict {
            Ok(Some(CodeVerdict::Right(checked))) => checked,
            Ok(Some(CodeVerdict::Wrong)) => return Judged::Refused(Refused::wrong(place)),
            Ok(Some(CodeVerdict::NotOpened(why))) => {
                tracing::error!(target: "api::routes", user = account.name, error = %why, "the seed of a second factor does not open, so no code of the phone is right. A recovery code still works");
                return Judged::Refused(Refused::wrong(place));
            }
            // Nothing says that the code was wrong.
            Ok(None) => {
                if let Some(place) = place {
                    place.given_back();
                }
                return Judged::NoFactor;
            }
            Err(error) => {
                if let Some(place) = place {
                    place.given_back();
                }
                return unread(error);
            }
        };
        if let Some(place) = &mut place {
            place.found_right();
        }
        Judged::Right(Right {
            checked,
            counted: Counted {
                place,
                codes: Arc::clone(&self.attempts.codes),
                account: account.id.clone(),
                mark: account.mark.clone(),
            },
        })
    }
}

impl Counted {
    /// The write is done. How many wrong codes came since the last good one.
    pub(super) fn done(self) -> u32 {
        match self.place {
            Some(place) => place.good(),
            None => self.codes.recovered(&self.account, &self.mark),
        }
    }

    /// The write found that another one used the code first, so it counts as a wrong one.
    pub(super) fn used_before(self) -> Refused {
        Refused::wrong(self.place)
    }
}

impl Refused {
    fn wrong(place: Option<Place>) -> Self {
        match place {
            Some(place) => {
                place.wrong();
                Self::WrongPhone
            }
            None => Self::WrongRecovery,
        }
    }

    /// The answer, with its lines in the log and what it counts. `attempt` is the try of the password at the keys of the
    /// caller. A wrong recovery code counts there as a failed login. Nothing else does, and none clears a failure of
    /// before. `setting` is the field that the answer names.
    pub(super) fn answer(
        self,
        state: &ApiState,
        attempt: Reservation<'_>,
        (id, name): (&str, &str),
        setting: Option<&str>,
    ) -> Problem {
        let problem = match self {
            Self::NoCode => Problem::new(
                StatusCode::UNAUTHORIZED,
                "code-needed",
                "This account needs a code too",
                "the password is right, and the account has a second factor. Send the code that the app on your \
                 phone shows, or a recovery code, as `code` beside the password",
            ),
            Self::ClockWrong => Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "clock-wrong",
                "The clock of the server is wrong",
                "the server cannot judge a code of your phone, because its clock reads earlier than its build. A \
                 recovery code works",
            ),
            Self::TooMany(wait) => too_many(wait),
            Self::WrongPhone => {
                wrong_code(name, "phone");
                auth::codes_guessed(&state.attempts, &state.auth, (id, name));
                not_the_code()
            }
            Self::WrongRecovery => {
                wrong_code(name, "recovery");
                attempt.failed();
                auth::login_failed(state, Some((id, name)));
                not_the_code()
            }
        };
        Problem {
            setting: setting.map(str::to_owned),
            ..problem
        }
    }
}

/// The line of a wrong code. Somebody has the password of the account, so it is a warning.
fn wrong_code(name: &str, kind: &str) {
    tracing::warn!(target: "api::routes", user = name, kind, "a wrong code of a second factor came with the right password");
}

/// The 401 of a wrong or a used code.
fn not_the_code() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "code-wrong",
        "That code is not right",
        "the code is wrong, or it was used before. Each code works once, so wait for the next one of your app",
    )
}

/// The 429 of an account with too many wrong codes.
fn too_many(wait: Duration) -> Problem {
    let seconds = u32::try_from(wait.as_secs().saturating_add(1)).unwrap_or(u32::MAX);
    let hours = seconds.div_ceil(60 * 60);
    Problem {
        wait: NonZeroU32::new(seconds),
        ..Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-codes",
            "Too many wrong codes",
            format!(
                "this account had {} wrong codes in the last 24 hours, so no code of a phone is judged for up to {hours} \
                 more hours. A recovery code works now, and a new password ends the wait",
                auth::codes::WRONG_CODES
            ),
        )
    }
    .counted(crate::telemetry::Counted::Refused(auth::Class::Login))
}
