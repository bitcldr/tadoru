//! The two steps that turn a second factor on for the own account.
//!
//! The first step makes a seed that waits, and a login asks for nothing more. The second step shows with a code that
//! the phone has that seed, and turns it on. It names the seed, so a page with an old QR code turns nothing on.
//!
//! The seed, its link and the recovery codes stand in the one answer that shows them, and nowhere else. The second
//! step gives the session a new cookie and a new forgery token. The old ones open nothing after its write.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Response};
use serde::{Serialize, Serializer};
use state::{
    Confirming, FactorBegun, FactorConfirmed, FactorId, PasswordWrite, RecoveryCodes, SeedChecked,
    SeedWaiting,
};
use tadoru_core::totp::{LoginCode, TotpCode};
use tadoru_core::{Secret, UnixSeconds};

use super::accounts::actor;
use super::code::{self, Takes, Whence};
use super::login::hooks;
use super::proof::{self, Person};
use super::second_factor::{ProofAlone, UNREAD, asked, begins, refused, too_late, uncertain};
use super::tokens::{rendered, shown};
use super::{Held, now_seconds};
use crate::auth::codes::Place;
use crate::guard::{Charge, Needs};
use crate::problem::Problem;
use crate::{ApiState, RequestBound, SealKeyNow, auth};

/// The part of the time of a request that the ask for the sealing key leaves for the write and the answer.
const FOR_THE_WRITE: Duration = Duration::from_secs(5);

/// A seed that waits for its first code, shown once.
#[derive(Serialize, utoipa::ToSchema)]
pub struct Enrollment {
    /// The id of this seed. Send it back with the first code. It is no secret.
    #[schema(example = "5f0c6a1e9b7d42388c1f0a2b3c4d5e6f")]
    pub enrollment: String,
    /// The seed in base32, for an app that takes a typed one. The server never shows it again.
    #[serde(serialize_with = "open")]
    #[schema(value_type = String, example = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")]
    pub secret: Secret,
    /// The same seed as a link, for the QR code that an app reads.
    #[serde(serialize_with = "open")]
    #[schema(value_type = String, example = "otpauth://totp/Tadoru:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Tadoru")]
    pub link: Secret,
    /// The last moment for its first code, in seconds since the Unix epoch. It is 10 minutes after the start.
    #[schema(value_type = i64, example = 1_789_138_016)]
    pub expires_at: UnixSeconds,
}

/// The first code of a seed that waits.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FirstCode {
    /// The `enrollment` of the answer with the seed.
    #[schema(example = "5f0c6a1e9b7d42388c1f0a2b3c4d5e6f")]
    pub enrollment: String,
    /// The six digits that the app on your phone shows for this seed.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String, example = "123 456")]
    pub code: tadoru_core::Secret,
}

impl std::fmt::Debug for FirstCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FirstCode(..)")
    }
}

/// A second factor that is on now, with its recovery codes, shown once.
#[derive(Serialize, utoipa::ToSchema)]
pub struct FactorTurnedOn {
    /// Ten codes for a lost phone. Each works once, in place of a code of the phone. The server keeps only a hash of
    /// each, so nobody can read them again.
    #[serde(serialize_with = "open_each")]
    #[schema(value_type = Vec<String>, min_items = 10, max_items = 10)]
    pub recovery_codes: Vec<Secret>,
    /// How many other sessions of the account ended.
    pub sessions_ended: usize,
    /// The new forgery token of this session. The old one does not work any more.
    #[serde(serialize_with = "open")]
    #[schema(value_type = String)]
    pub csrf: Secret,
}

fn open<S: Serializer>(secret: &Secret, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose())
}

fn open_each<S: Serializer>(secrets: &[Secret], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(secrets.iter().map(Secret::expose))
}

/// The room of the answer with a seed, beside its link.
pub(super) const SEED_ROOM: usize = 256;

/// The room of the answer with the ten codes and the new forgery token.
pub(super) const TURNED_ON_ROOM: usize = 512;

/// Begin a second factor for your own account.
///
/// The answer has a new seed, once. Scan its link with the app on your phone, and send the first code with `PUT` in
/// the next 10 minutes. Until then the login does not change. A second call puts a new seed in the place of the one
/// that waits, so call again if you do not get the answer.
///
/// Role: any role, for your own account alone. An administrator cannot do it for somebody else.
#[utoipa::path(
    post,
    path = "/api/accounts/{account}/totp",
    tag = "accounts",
    security(("session" = [])),
    params(
        ("account" = String, Path, description = "The id of your own account", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(content = ProofAlone, description = "The current password of your account. It has no second factor yet, so a `code` is ignored", example = json!({"proof": {"password": "a long enough passphrase"}})),
    responses(
        (status = 200, body = Enrollment, description = "The seed, shown this once only", example = json!({"enrollment": "5f0c6a1e9b7d42388c1f0a2b3c4d5e6f", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "link": "otpauth://totp/Tadoru:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Tadoru", "expires_at": 1_789_138_016})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The password in `proof` is not the one of your account, which counts as a failed login. The answer has `setting` set to `proof`. Or: your account changed during the request, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account is not your own one, with the same words for an id that is not there. Or (`proof-needed`): no `proof`, with `setting` set to `proof`, or an API token asked"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "Your account has a second factor that is on (`factor-on`). Take it away first"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A `code` that is no code (`invalid-code`), a field of the wrong type or a field that the body does not have"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. `Retry-After` has the wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or writing the seed failed, and nothing changed. Or: the stored password of the account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: the server has no key to seal the seed with now (`no-seal-key`), and its log says why. Or: the request took too long (`out-of-time`, `still-writing`). Send it again"),
    ),
)]
pub(super) async fn begin_factor(
    State(state): State<ApiState>,
    Path(account): Path<String>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    bound: Option<axum::Extension<RequestBound>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Result<Response, Problem> {
    let caller = auth::writer(&state, &headers, whence.client, Needs::Own, now_seconds).await?;
    proof::session_alone(&caller)?;
    own(&state, &caller, &account)?;
    let read = asked(&headers, &body, Takes::Either)?;
    let owner = caller.id.clone();
    let on = auth::read(&state, move |store| store.factor_is_on(&owner)).await?;
    if on.map_err(|error| Problem::storage(UNREAD, error))? {
        return Err(factor_on());
    }
    let Person { proved, attempt } =
        proof::proved_by(&state, &caller, whence, charge.clone(), read).await?;

    let work = async move {
        let key = key_of_the_file(&state, bound.as_ref()).await?;

        let auth = Arc::clone(&state.auth);
        let (id, name) = (caller.id.clone(), caller.name.clone());
        let held = Held::of(charge);
        let bound = begins(bound, begun_late);
        let begun = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let (seed, new) = match key.new_factor(&id) {
                Ok(made) => made,
                Err(why) => return Ok(Begun::NoSeed(why.to_string())),
            };
            let mut answer = Enrollment {
                enrollment: new.id().text(),
                secret: seed.base32(),
                link: seed.link(&name),
                expires_at: UnixSeconds::new(0),
            };
            if bound.is_some_and(|bound| bound.passed()) {
                return Ok(Begun::Late);
            }
            let clock = || UnixSeconds::new(now_seconds());
            Ok(match auth.begin_factor(new, &proved, clock)? {
                FactorBegun::Refused(why) => Begun::Refused(why),
                FactorBegun::Waits { until } => {
                    answer.expires_at = until;
                    // If it has no room, nobody saw the seed, and the next one takes its place.
                    let room = SEED_ROOM + answer.link.expose().len();
                    rendered(&answer, room).map_or_else(
                        || Begun::NoSeed(String::from("the answer did not fit its room")),
                        Begun::Waits,
                    )
                }
            })
        })
        .await;

        let failed = "Beginning the second factor failed";
        match begun {
            Ok(Ok(Begun::Waits(text))) => {
                attempt.succeeded();
                tracing::info!(target: "api::routes", user = caller.name.as_str(), account = caller.id.as_str(), "a new second factor waits for its first code");
                Ok(shown(text))
            }
            // It came on after the first look. The session tells its person the same.
            Ok(Ok(Begun::Refused(PasswordWrite::FactorOn))) => Err(factor_on()),
            Ok(Ok(Begun::Refused(why))) => Err(refused(&state, attempt, why)),
            Ok(Ok(Begun::Late)) => Err(too_late()),
            Ok(Ok(Begun::NoSeed(why))) => Err(Problem::storage(failed, why)),
            Ok(Err(error)) => Err(Problem::store(failed, &error)),
            Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
        }
    };
    proof::ended(auth::to_its_end(work).await)?
}

/// The key of the seeds, after the secret task found it in its file and synced the file.
///
/// The ask and the write after it have one end, the one of the request. The ask leaves the write its part.
async fn key_of_the_file(
    state: &ApiState,
    bound: Option<&axum::Extension<RequestBound>>,
) -> Result<state::SealingKey, Problem> {
    let until = match bound {
        Some(axum::Extension(bound)) => bound
            .until()
            .checked_sub(FOR_THE_WRITE)
            .unwrap_or_else(tokio::time::Instant::now),
        None => tokio::time::Instant::now() + crate::WRITE_TIMEOUT,
    };
    let control = state.node_secrets.as_ref().ok_or_else(no_seal_key)?;
    // The control wrote its line.
    control.sealing_key(until).await.map_err(|_| no_seal_key())
}

/// What became of a new seed, with the text of the answer.
enum Begun {
    Waits(zeroize::Zeroizing<Vec<u8>>),
    Refused(PasswordWrite),
    /// The request ended before the write began. Nothing changed.
    Late,
    /// There is nothing to show, for this reason. It has no part of a secret.
    NoSeed(String),
}

/// Turn the second factor of your own account on with its first code.
///
/// The answer has ten recovery codes, once, and a new cookie and a new forgery token for this session. The old ones
/// stop working. Your other sessions end, and the API tokens stay. From now on a login asks for a code. If you do not
/// get the answer, log in again. If the login asks for a code, the factor is on: send the next code of your phone, and
/// make new recovery codes.
///
/// `enrollment` names the seed of your last `POST`. A wrong code counts with the other wrong codes of the account.
///
/// Role: any role, for your own account alone.
#[utoipa::path(
    put,
    path = "/api/accounts/{account}/totp",
    tag = "accounts",
    security(("session" = [])),
    params(
        ("account" = String, Path, description = "The id of your own account", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(content = FirstCode, example = json!({"enrollment": "5f0c6a1e9b7d42388c1f0a2b3c4d5e6f", "code": "123 456"})),
    responses(
        (status = 200, body = FactorTurnedOn, description = "The second factor is on. `Set-Cookie` has the new cookie of this session, which ends when the old one did. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"recovery_codes": ["k7qd-2m7x-aaaa-bbbb", "a2b3-c4d5-e6f7-g2h3", "m4n5-p6q7-r2s3-t4u5", "b7c6-d5e4-f3g2-h7i6", "q2w3-e4r5-t6y7-u2i3", "z7x6-c5v4-b3n2-m7a6", "s2d3-f4g5-h6j7-k2l3", "p7o6-i5u4-y3t2-r7e6", "w2q3-a4s5-d6f7-g3h4", "j5k6-l7m2-n3b4-v5c6"], "sessions_ended": 1, "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The code is wrong (`code-wrong`), with `setting` set to `code`. The seed still waits. Or: your session or your account changed during the request, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account is not your own one, with the same words for an id that is not there. Or: an API token asked (`proof-needed`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The seed that `enrollment` names does not wait any more: another one took its place, it is older than 10 minutes, or there is none (`enrollment-replaced`). The code was not judged. Or: a second factor is on already (`factor-on`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A `code` that has no six digits (`invalid-code`), a field that is not there or of the wrong type, or a field that the body does not have"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "The account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a new password ends it"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or the write failed, and no second factor is on"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). Or: the server has no key for the seed now (`no-seal-key`), and its log says why. The code did not count, and no second factor is on. Or: the request took too long before its write (`out-of-time`), or during it, and then the second factor can be on (`still-writing`)"),
    ),
)]
pub(super) async fn confirm_factor(
    State(state): State<ApiState>,
    Path(account): Path<String>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    bound: Option<axum::Extension<RequestBound>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Result<Response, Problem> {
    let (caller, session) =
        auth::changing_session(&state, &headers, whence.client, now_seconds).await?;
    own(&state, &caller, &account)?;
    let FirstCode { enrollment, code } = crate::problem::secret_json_of(&headers, &body)?;
    let code = first_code(&code)?;

    // The place of the code is settled where the request ended too.
    let work = async move {
        let first = First {
            account: caller.id.clone(),
            enrollment,
            code,
            clock: state.clock.clone(),
            key: state.seal_key.clone(),
            attempts: Arc::clone(&state.attempts),
        };
        let judged = auth::read(&state, move |store| {
            let judged = first.judged(store);
            hooks::judged(store, &first.account);
            judged
        });
        let judged = judged.await?;
        let failed = "Turning the second factor on failed";
        let (checked, mark, place) = match judged.map_err(|error| Problem::store(failed, &error))? {
            FirstJudged::Right(right) => *right,
            FirstJudged::Refused(problem) => {
                tracing::info!(target: "api::routes", user = caller.name.as_str(), account = caller.id.as_str(), reason = %problem.kind, "the first code of a second factor was refused");
                return Err(*problem);
            }
        };

        // The seed opened with the key in memory. If the file of that key is gone, the phone gives no good code after
        // a restart, so nothing turns on then. A right code has no part in the count, so it stays good.
        key_of_the_file(&state, bound.as_ref()).await?;

        let auth = Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let bound = begins(bound, confirmed_late);
        let ends = session.expires_at;
        let confirmed = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            // A right code is no guess, so its place goes back at the end of the write, whatever that did.
            let _place = place;
            let codes = match RecoveryCodes::generate() {
                Ok(codes) => codes,
                Err(state::NoRandom) => {
                    return Ok(Confirmed::NoText("the system gave no random octets"));
                }
            };
            let secret = Secret::generate(32);
            let mut answer = FactorTurnedOn {
                recovery_codes: codes.texts().collect(),
                // The longest number, so the look at the room holds for each count.
                sessions_ended: usize::MAX,
                csrf: Secret::generate(32),
            };
            // An answer with no room must not turn anything on.
            if rendered(&answer, TURNED_ON_ROOM).is_none() {
                return Ok(Confirmed::NoText("the answer did not fit its room"));
            }
            if bound.is_some_and(|bound| bound.passed()) {
                return Ok(Confirmed::Late);
            }
            let verifier = tadoru_core::hash_token(&secret);
            let confirming = Confirming {
                session: &session,
                mark: &mark,
                verifier: &verifier,
                csrf: answer.csrf.expose(),
                codes,
            };
            let clock = || UnixSeconds::new(now_seconds());
            let confirmed = auth.confirm_factor(&checked, confirming, &by, clock)?;
            if let FactorConfirmed::On { sessions } = confirmed {
                answer.sessions_ended = sessions;
            }
            let cookie = Secret::new(format!("{}.{}", session.id, secret.expose()));
            Ok(Confirmed::Wrote(confirmed, answer, cookie))
        })
        .await;

        match confirmed {
            Ok(Ok(Confirmed::Wrote(FactorConfirmed::On { sessions }, answer, cookie))) => {
                tracing::info!(target: "api::routes", user = caller.name.as_str(), account = caller.id.as_str(), sessions, "a second factor was turned on");
                let left = ends.value().saturating_sub(now_seconds()).max(0);
                let cookie = auth::session_cookie(whence.door, cookie.expose(), left);
                // Not reachable: a longer number had room.
                let text = rendered(&answer, TURNED_ON_ROOM);
                let answer = text.map_or_else(confirmed_late, shown);
                Ok((
                    AppendHeaders([(header::SET_COOKIE, cookie)]),
                    [(header::VARY, "Cookie")],
                    answer,
                )
                    .into_response())
            }
            Ok(Ok(Confirmed::Wrote(FactorConfirmed::Moved, ..))) => Err(proof::moved()),
            Ok(Ok(Confirmed::Wrote(FactorConfirmed::FactorOn, ..))) => Err(factor_on()),
            Ok(Ok(Confirmed::Wrote(FactorConfirmed::Replaced, ..))) => Err(replaced()),
            Ok(Ok(Confirmed::Late)) => Err(too_late()),
            Ok(Ok(Confirmed::NoText(why))) => Err(Problem::storage(failed, why)),
            Ok(Err(error)) => Err(Problem::store(failed, &error)),
            Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
        }
    };
    proof::ended(auth::to_its_end(work).await)?
}

/// What became of a confirmation, with the parts of the answer and the new cookie.
enum Confirmed {
    Wrote(FactorConfirmed, FactorTurnedOn, Secret),
    /// The request ended before the write began. Nothing changed.
    Late,
    /// There is nothing to show, so nothing changed.
    NoText(&'static str),
}

/// The first code of a seed, and what judges it.
struct First {
    account: String,
    enrollment: String,
    code: TotpCode,
    clock: Option<Arc<tadoru_core::ClockGate>>,
    key: Option<SealKeyNow>,
    attempts: Arc<auth::Attempts>,
}

enum FirstJudged {
    /// With the mark that the account had before its seed was read, and the place of the code.
    Right(Box<(SeedChecked, state::AccountMark, Place)>),
    Refused(Box<Problem>),
}

impl First {
    /// The verdict, on the thread of the read. A seed that the caller does not name takes no place in the count.
    fn judged(&self, store: &state::AuthStore) -> Result<FirstJudged, state::StoreError> {
        let refused = |problem| Ok(FirstJudged::Refused(Box::new(problem)));
        // One look at the clock, for the age of the seed, the gate and the check.
        let wall = SystemTime::now();
        let now = UnixSeconds::of(wall);
        let Some(account) = store.account(&self.account)? else {
            return refused(proof::moved());
        };
        let Some(id) = FactorId::parse(&self.enrollment) else {
            return refused(replaced());
        };
        let seed = match store.waiting_seed(&account.id, &id, now)? {
            SeedWaiting::Waits(seed) => seed,
            SeedWaiting::FactorOn => return refused(factor_on()),
            SeedWaiting::Replaced => return refused(replaced()),
        };
        if code::is_clock_wrong(self.clock.as_deref(), wall) {
            return refused(code::clock_wrong(Takes::PhoneAlone));
        }
        let codes = &self.attempts.codes;
        let mut place = match codes.begin(&account.id, &account.mark, Instant::now()) {
            Ok(place) => place.of_a_new_seed(),
            Err(wait) => return refused(code::too_many(wait, Takes::PhoneAlone)),
        };
        let key = self.key.as_ref().and_then(SealKeyNow::get);
        match seed.check(&self.code, key.as_deref(), now) {
            Ok(Some(checked)) => {
                place.found_right();
                Ok(FirstJudged::Right(Box::new((checked, account.mark, place))))
            }
            Ok(None) => {
                place.wrong();
                refused(Problem {
                    setting: Some(String::from(CODE)),
                    ..code::not_the_code()
                })
            }
            // Nothing says that the code was wrong.
            Err(why) => {
                place.given_back();
                tracing::error!(target: "api::routes", user = account.name.as_str(), error = %why, "the seed of a new second factor does not open, so its first code cannot be judged");
                refused(no_seal_key())
            }
        }
    }
}

/// The field with the first code.
const CODE: &str = "code";

/// The six digits of `text`. A recovery code is none, because a seed that waits has no codes yet.
fn first_code(text: &Secret) -> Result<TotpCode, Problem> {
    match LoginCode::parse(text.expose()) {
        Some(LoginCode::Totp(code)) => Ok(code),
        Some(LoginCode::Recovery(_)) | None => Err(Problem {
            setting: Some(String::from(CODE)),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-code",
                "That is no code",
                "send the six digits that the app on your phone shows for this seed",
            )
        }),
    }
}

/// Refuse another account than the one of the session, with no read, so the answer is one for each other id.
fn own(state: &ApiState, caller: &auth::Caller, account: &str) -> Result<(), Problem> {
    if account == caller.id {
        return Ok(());
    }
    caller.refused(state, "the second factor of another account");
    Err(Problem::forbidden(
        "you turn on a second factor for your own account alone",
    ))
}

fn factor_on() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "factor-on",
        "A second factor is on already",
        "the account has a second factor that is on, so nothing changed. Take it away first, then begin a new one",
    )
}

fn replaced() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "enrollment-replaced",
        "That seed does not wait any more",
        "another seed took its place, or it waited longer than 10 minutes. The code was not judged, and nothing changed. \
         Begin again and scan the new code",
    )
}

fn no_seal_key() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "no-seal-key",
        "The server cannot keep a second factor now",
        "the server has no key for the seed of a second factor now, so nothing changed. Its log says why. Begin again \
         later",
    )
}

fn begun_late() -> Response {
    uncertain(
        "the write of the new seed did not end in time, and it can still end. No login asks for it. Send the request \
         again, and scan the new seed",
    )
}

fn confirmed_late() -> Response {
    uncertain(
        "the write did not end in time, and it can still end. Log in again, and send a code of your phone if the login \
         asks for one. Then look at the second factor of your account: if it is on, make new recovery codes",
    )
}
