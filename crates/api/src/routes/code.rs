//! The code of the second factor, in each route that takes a password: how it is read, how it is judged, and
//! what each refusal says and counts.
//!
//! A code is judged only after the right password. So a person who does not have the password gets one answer, and
//! learns nothing of a factor. What the judge finds right is used up by the write that it is for, and by no other.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use state::{Account, AccountMark, AuthStore, CodeChecked, CodeVerdict, StoreError};
use tadoru_core::totp::LoginCode;
use tadoru_core::{Clock, ClockGate, UnixSeconds};

use super::login::hooks;
use crate::auth::codes::{Codes, Place};
use crate::auth::{self, Attempts, Reservation};
use crate::guard::{Client, FromDoor};
use crate::problem::Problem;
use crate::{ApiState, SealKeyNow};

/// Where a request with a password came from, for the line of a wrong code.
#[derive(Debug, Clone, Copy)]
pub(super) struct Whence {
    pub(super) client: Client,
    pub(super) door: crate::Door,
    /// The uid on the other end of the socket.
    pub(super) uid: Option<u32>,
}

impl<S: Send + Sync> FromRequestParts<S> for Whence {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        let client = Client::from_request_parts(parts, state).await?;
        let FromDoor(door) = FromDoor::from_request_parts(parts, state).await?;
        // It is there on the socket alone.
        let uid = parts.extensions.get::<crate::Peer>().map(|peer| peer.uid);
        Ok(Self { client, door, uid })
    }
}

/// The code in the field `code` of a body, or of the proof in it. A text that is no code is refused here, before
/// anything is read, so the refusal says nothing of an account and counts nowhere. It names `setting`, the field of
/// the body that has the code.
pub(super) fn read(text: Option<String>, setting: &str) -> Result<Option<LoginCode>, Problem> {
    let Some(text) = text.map(tadoru_core::Secret::new) else {
        return Ok(None);
    };
    LoginCode::parse(text.expose())
        .map(Some)
        .ok_or_else(|| Problem {
            setting: Some(setting.to_owned()),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-code",
                "That is no code",
                "a code has the six digits that the app on your phone shows, or the 16 characters of a recovery code",
            )
        })
}

/// Which codes a route takes as a proof, for the words of its refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Takes {
    /// A code of the phone or a recovery code.
    Either,
    /// A code of the phone alone. The route makes new recovery codes, and one that is used up for them leaves the
    /// person with nothing where the answer gets lost. The first code of a new seed is of this kind too.
    PhoneAlone,
}

impl Takes {
    /// Refuse a code that the route does not take, before anything is read and before any hash. So nothing is used
    /// up, and nothing counts. It names `setting`, as [`read`] does.
    pub(super) fn accepts(self, code: Option<&LoginCode>, setting: &str) -> Result<(), Problem> {
        match (self, code) {
            (Self::PhoneAlone, Some(LoginCode::Recovery(_))) => Err(Problem {
                setting: Some(setting.to_owned()),
                ..Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "recovery-code-not-taken",
                    "A recovery code does not work here",
                    "send the six digits that the app on your phone shows. This recovery code is not used up. If the phone \
                     is lost, take the second factor away with a recovery code, and turn it on again with the new phone",
                )
            }),
            (Self::Either | Self::PhoneAlone, _) => Ok(()),
        }
    }
}

/// What a code is judged with.
pub(super) struct Judge {
    attempts: Arc<Attempts>,
    /// Asked at the check, because a server makes the key with its first factor, which a request can overtake.
    key: Option<SealKeyNow>,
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

/// Whether the clock of the server is known to be wrong at `wall`, so no code of a phone can be judged.
pub(super) fn is_clock_wrong(clock: Option<&ClockGate>, wall: SystemTime) -> bool {
    clock.is_some_and(|gate| gate.clock(wall, Instant::now()) == Clock::Wrong)
}

impl Judge {
    pub(super) fn new(state: &ApiState, code: Option<LoginCode>) -> Self {
        Self {
            attempts: Arc::clone(&state.attempts),
            key: state.seal_key.clone(),
            clock: state.clock.clone(),
            code,
        }
    }

    /// Judge the code for `account`, as it was when its password was checked, in one read of the store with a place
    /// and the budget of the request. An error is the answer where that read came too late. The caller runs it to
    /// its end ([`auth::to_its_end`]), with what becomes of the verdict.
    pub(super) async fn judged(
        self,
        state: &ApiState,
        account: &Account,
    ) -> Result<Judged, Problem> {
        let owner = account.clone();
        let read = auth::read(state, move |store| {
            let judged = self.judge(store, &owner);
            hooks::judged(store, &owner.id);
            judged
        });
        let judged = read.await?.unwrap_or_else(|error| {
            tracing::error!(target: "api::routes", user = account.name, %error, "the second factor of an account could not be read, so its code is refused");
            Judged::Unread
        });
        if !matches!(judged, Judged::NoFactor) {
            // A check that nothing settled can owe the alarm.
            auth::codes_guessed(&state.attempts, &state.auth, (&account.id, &account.name));
        }
        Ok(judged)
    }

    /// The verdict, on the thread of the read. A code of the phone takes its place in the count before it is looked at.
    fn judge(&self, store: &AuthStore, account: &Account) -> Result<Judged, StoreError> {
        if !store.factor_is_on(&account.id)? {
            return Ok(Judged::NoFactor);
        }
        let Some(code) = &self.code else {
            return Ok(Judged::Refused(Refused::NoCode));
        };
        // One look at the clock, for the gate and for the check.
        let wall = SystemTime::now();
        let mut place = match code {
            LoginCode::Recovery(_) => None,
            LoginCode::Totp(_) => {
                if is_clock_wrong(self.clock.as_deref(), wall) {
                    return Ok(Judged::Refused(Refused::ClockWrong));
                }
                let codes = &self.attempts.codes;
                match codes.begin(&account.id, &account.mark, Instant::now()) {
                    Ok(place) => Some(place),
                    Err(wait) => return Ok(Judged::Refused(Refused::TooMany(wait))),
                }
            }
        };
        let key = self.key.as_ref().and_then(SealKeyNow::get);
        let verdict = store.check_code(&account.id, code, key.as_deref(), UnixSeconds::of(wall));
        let checked = match verdict {
            Ok(Some(CodeVerdict::Right(checked))) => checked,
            Ok(Some(CodeVerdict::Wrong)) => return Ok(Judged::Refused(Refused::wrong(place))),
            Ok(Some(CodeVerdict::NotOpened(why))) => {
                tracing::error!(target: "api::routes", user = account.name, error = %why, "the seed of a second factor does not open, so no code of the phone is right. A recovery code still works");
                return Ok(Judged::Refused(Refused::wrong(place)));
            }
            // Nothing says that the code was wrong.
            nothing @ (Ok(None) | Err(_)) => {
                if let Some(place) = place {
                    place.given_back();
                }
                return nothing.map(|_| Judged::NoFactor);
            }
        };
        if let Some(place) = &mut place {
            place.found_right();
        }
        Ok(Judged::Right(Right {
            checked,
            counted: Counted {
                place,
                codes: Arc::clone(&self.attempts.codes),
                account: account.id.clone(),
                mark: account.mark.clone(),
            },
        }))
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
    /// before. `setting` is the field that the answer names, and `takes` says which code the words ask for.
    pub(super) fn answer(
        self,
        state: &ApiState,
        attempt: Reservation,
        (id, name): (&str, &str),
        whence: Whence,
        (setting, takes): (Option<&str>, Takes),
    ) -> Problem {
        let problem = match self {
            Self::NoCode => Problem::new(
                StatusCode::UNAUTHORIZED,
                "code-needed",
                "This account needs a code too",
                match takes {
                    Takes::Either => {
                        "the password is right, and the account has a second factor. Send the code that the app on \
                         your phone shows, or a recovery code, as `code` beside the password"
                    }
                    Takes::PhoneAlone => {
                        "the password is right, and the account has a second factor. Send the code that the app on \
                         your phone shows as `code` beside the password. A recovery code does not work here"
                    }
                },
            ),
            Self::ClockWrong => clock_wrong(takes),
            Self::TooMany(wait) => too_many(wait, takes),
            Self::WrongPhone => {
                wrong_code(name, "phone", whence);
                auth::codes_guessed(&state.attempts, &state.auth, (id, name));
                not_the_code()
            }
            Self::WrongRecovery => {
                wrong_code(name, "recovery", whence);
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

/// The line of a wrong code, with where it came from, as the line of a failed login has it. Somebody has the password
/// of the account, so it is a warning. The text of the code is in no line.
fn wrong_code(name: &str, kind: &str, whence: Whence) {
    let Whence { client, door, uid } = whence;
    tracing::warn!(
        target: "api::routes",
        ?door,
        client = client.0.map(tracing::field::display),
        uid,
        user = name,
        kind,
        "a wrong code of a second factor came with the right password"
    );
}

/// The 401 of a wrong or a used code.
pub(super) fn not_the_code() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "code-wrong",
        "That code is not right",
        "the code is wrong, or it was used before. Each code works once, so wait for the next one of your app",
    )
}

/// The 503 of a server whose clock is wrong, so no code of a phone is judged.
pub(super) fn clock_wrong(takes: Takes) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "clock-wrong",
        "The clock of the server is wrong",
        match takes {
            Takes::Either => {
                "the server cannot judge a code of your phone, because its clock reads earlier than its build. A recovery \
                 code works"
            }
            Takes::PhoneAlone => {
                "the server cannot judge a code of your phone, because its clock reads earlier than its build. Set the \
                 clock first, because a recovery code does not work here"
            }
        },
    )
}

/// The 429 of an account with too many wrong codes.
pub(super) fn too_many(wait: Duration, takes: Takes) -> Problem {
    let seconds = u32::try_from(wait.as_secs().saturating_add(1)).unwrap_or(u32::MAX);
    let hours = seconds.div_ceil(60 * 60);
    let way = match takes {
        Takes::Either => "A recovery code works now, and a new password ends the wait",
        Takes::PhoneAlone => "A recovery code does not work here. A new password ends the wait",
    };
    Problem {
        wait: NonZeroU32::new(seconds),
        ..Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-codes",
            "Too many wrong codes",
            format!(
                "this account had {} wrong codes in the last 24 hours, so no code of a phone is judged for up to {hours} \
                 more hours. {way}",
                auth::codes::WRONG_CODES
            ),
        )
    }
    .counted(crate::telemetry::Counted::Refused(auth::Class::Login))
}
