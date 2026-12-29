//! The routes of a second factor that is on: new recovery codes for the own account, and the removal, for the own
//! account or by an administrator for another one.
//!
//! The account of the caller comes from the session that the server proved. The path is only compared with it. Both
//! routes take the proof of the caller again, and the write asks for all of it once more.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::ser::SerializeSeq as _;
use serde::{Serialize, Serializer};
use state::{CodesRenewed, FactorTaken, PasswordWrite, RecoveryCodes};
use tadoru_core::UnixSeconds;
use zeroize::Zeroizing;

use super::accounts::actor;
use super::code::{Takes, Whence};
use super::proof::{self, Attempt, Person, Proof, Read};
use super::tokens::{rendered, shown};
use super::{Held, now_seconds};
use crate::guard::{Charge, Needs};
use crate::problem::Problem;
use crate::{ApiState, RequestBound, auth};

/// The proof of the caller, and nothing else.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProofAlone {
    /// Required, also where you change the second factor of another account: it is always the proof of your own one.
    #[serde(default)]
    #[schema(required = true, nullable = false)]
    pub proof: Option<Proof>,
}

/// The new recovery codes of an account, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NewRecoveryCodes {
    /// Ten codes. Each works once, in place of a code of the phone. The server keeps only a hash of each, so nobody
    /// can read them again.
    #[serde(serialize_with = "texts")]
    #[schema(value_type = Vec<String>, min_items = 10, max_items = 10)]
    pub recovery_codes: RecoveryCodes,
}

fn texts<S: Serializer>(codes: &RecoveryCodes, serializer: S) -> Result<S::Ok, S::Error> {
    let texts = codes.texts();
    let mut list = serializer.serialize_seq(Some(texts.len()))?;
    for text in texts {
        list.serialize_element(text.expose())?;
    }
    list.end()
}

/// What the removal of a second factor ended.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FactorOff {
    /// How many sessions of the account ended. The session of this request goes on.
    pub sessions_ended: usize,
}

/// The room of the answer that shows ten codes.
pub(super) const CODES_ROOM: usize = 512;

/// Make ten new recovery codes for your own account.
///
/// The old codes stop working, used or not. The code in `proof` has to be one of your phone, because a recovery code
/// that you use up here leaves you with nothing if the answer gets lost. No session ends. If you do not get the answer,
/// send the request again with the next code of your phone: the codes that you did not see stop working then.
///
/// Role: any role, for your own account alone. An administrator cannot do it for somebody else.
#[utoipa::path(
    post,
    path = "/api/accounts/{account}/recovery-codes",
    tag = "accounts",
    security(("session" = [])),
    params(
        ("account" = String, Path, description = "The id of your own account", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(content = ProofAlone, description = "The current password of your account and a code of your phone", example = json!({"proof": {"password": "a long enough passphrase", "code": "123 456"}})),
    responses(
        (status = 200, body = NewRecoveryCodes, description = "The ten codes, shown this once only", example = json!({"recovery_codes": ["k7qd-2m7x-aaaa-bbbb", "a2b3-c4d5-e6f7-g2h3", "m4n5-p6q7-r2s3-t4u5", "b7c6-d5e4-f3g2-h7i6", "q2w3-e4r5-t6y7-u2i3", "z7x6-c5v4-b3n2-m7a6", "s2d3-f4g5-h6j7-k2l3", "p7o6-i5u4-y3t2-r7e6", "w2q3-a4s5-d6f7-g3h4", "j5k6-l7m2-n3b4-v5c6"]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The password in `proof` is not the one of your account, which counts as a failed login. Or: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account changed during the request, and the old codes stay"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account is not your own one, with the same words for an id that is not there. Or (`proof-needed`): no `proof`, with `setting` set to `proof`, or an API token asked"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "Your account has no second factor that is on (`factor-off`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A recovery code in `proof` (`recovery-code-not-taken`), which is not used up. Or: a `code` that is no code (`invalid-code`). Or: a field of the wrong type or a field that the body does not have"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or writing the codes failed, and the old codes stay. Or: the stored password of the account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). Or: the request took too long, and then the new codes can be in place (`still-writing`). Make new ones again"),
    ),
)]
pub(super) async fn renew_recovery_codes(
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
    // With no read, so the answer is one for each id that is not the own one.
    if account != caller.id {
        caller.refused(&state, "the recovery codes of another account");
        return Err(Problem::forbidden(
            "you make recovery codes for your own account alone",
        ));
    }
    let read = asked(&headers, &body, Takes::PhoneAlone)?;
    let owner = caller.id.clone();
    let on = auth::read(&state, move |store| store.factor_is_on(&owner)).await?;
    if !on.map_err(|error| Problem::storage(UNREAD, error))? {
        return Err(factor_off());
    }
    let Person { proved, attempt } =
        proof::proved_by(&state, &caller, whence, charge.clone(), read).await?;

    let work = async move {
        let auth = Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let bound = begins(bound, codes_late);
        let made = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let codes = match RecoveryCodes::generate() {
                Ok(codes) => codes,
                Err(state::NoRandom) => {
                    return Ok(Made::NoText("the system gave no random octets"));
                }
            };
            // The text comes first, so a text that fails leaves the old codes.
            let new = NewRecoveryCodes {
                recovery_codes: codes,
            };
            let Some(text) = rendered(&new, CODES_ROOM) else {
                return Ok(Made::NoText("the answer did not fit its room"));
            };
            if bound.is_some_and(|bound| bound.passed()) {
                return Ok(Made::Late);
            }
            let clock = || UnixSeconds::new(now_seconds());
            auth.renew_recovery_codes(new.recovery_codes, &proved, &by, clock)
                .map(|renewed| Made::Wrote(renewed, text))
        })
        .await;

        let failed = "Writing the recovery codes failed";
        match made {
            Ok(Ok(Made::Wrote(CodesRenewed::Done, text))) => {
                attempt.succeeded();
                tracing::info!(target: "api::routes", user = caller.name.as_str(), account = caller.id.as_str(), "new recovery codes took the place of the old ones");
                Ok(shown(text))
            }
            Ok(Ok(Made::Wrote(CodesRenewed::FactorOff, _))) => Err(factor_off()),
            Ok(Ok(Made::Wrote(CodesRenewed::Refused(why), _))) => {
                Err(refused(&state, attempt, why))
            }
            Ok(Ok(Made::Late)) => Err(too_late()),
            Ok(Ok(Made::NoText(why))) => Err(Problem::storage(failed, why)),
            Ok(Err(error)) => Err(Problem::store(failed, &error)),
            Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
        }
    };
    proof::ended(auth::to_its_end(work).await)?
}

/// What became of new recovery codes, with the text of the answer.
enum Made {
    Wrote(CodesRenewed, Zeroizing<Vec<u8>>),
    /// The request ended before the write began. Nothing changed.
    Late,
    /// There is nothing to show, so nothing changed.
    NoText(&'static str),
}

/// Take the second factor of an account away.
///
/// Its recovery codes go too, and its password alone logs in after this. Take away your own one with a code of your
/// phone or with a recovery code: your other sessions end, and this one goes on. An administrator takes away the one of
/// another account, for a person who lost the phone and the recovery codes: all sessions of that account end. The API
/// tokens of the account stay. `proof` is always the one of your own account.
///
/// If you do not get the answer, read the session again. It has no `second_factor_since` where the factor is off.
///
/// Role: any role for your own account, and `admin` for another one.
#[utoipa::path(
    delete,
    path = "/api/accounts/{account}/totp",
    tag = "accounts",
    security(("session" = [])),
    params(
        ("account" = String, Path, description = "The id of the account that loses its second factor", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(content = ProofAlone, description = "The current password of your own account, with a code where your account has a second factor", example = json!({"proof": {"password": "a long enough passphrase", "code": "123 456"}})),
    responses(
        (status = 200, body = FactorOff, description = "The second factor is off", example = json!({"sessions_ended": 2})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The password in `proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account changed during the request, or you are no administrator any more, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account is another one and you have no `admin`, with the same words for an id that is not there. Or (`proof-needed`): no `proof`, with `setting` set to `proof`, or an API token asked"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such account, which only an administrator learns"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The account has no second factor that is on (`factor-off`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A `code` that is no code (`invalid-code`), a field of the wrong type or a field that the body does not have"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the account or the write failed, and the second factor stays. Or: the stored password of your account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works. Or: the request took too long, and then the second factor can be off (`still-writing`)"),
    ),
)]
pub(super) async fn take_factor(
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
    // The right comes before each read, so a caller with no `admin` learns nothing of another account.
    let own = account == caller.id;
    if !own && !caller.administers() {
        caller.refused(&state, "the role `admin`");
        return Err(Problem::forbidden(
            "only an administrator takes the second factor of another account away",
        ));
    }
    let read = asked(&headers, &body, Takes::Either)?;
    let id = account.clone();
    let on = auth::read(&state, move |store| {
        Ok::<_, state::StoreError>(match own || store.account(&id)?.is_some() {
            true => Some(store.factor_is_on(&id)?),
            false => None,
        })
    });
    match on.await?.map_err(|error| Problem::storage(UNREAD, error))? {
        Some(true) => {}
        Some(false) => return Err(factor_off()),
        None => return Err(no_account()),
    }
    let Person { proved, attempt } =
        proof::proved_by(&state, &caller, whence, charge.clone(), read).await?;

    let work = async move {
        let auth = Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let bound = begins(bound, off_late);
        let taken = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            if bound.is_some_and(|bound| bound.passed()) {
                return Ok((None, account));
            }
            let clock = || UnixSeconds::new(now_seconds());
            auth.take_factor(&account, &proved, &by, clock)
                .map(|taken| (Some(taken), account))
        })
        .await;

        let failed = "Taking the second factor away failed";
        match taken {
            Ok(Ok((Some(FactorTaken::Off { sessions }), account))) => {
                attempt.succeeded();
                tracing::info!(target: "api::routes", user = caller.name.as_str(), account = account.as_str(), sessions, "a second factor was taken away");
                let sessions_ended = sessions;
                Ok(Json(FactorOff { sessions_ended }).into_response())
            }
            Ok(Ok((Some(FactorTaken::Missing), _))) => Err(no_account()),
            Ok(Ok((Some(FactorTaken::WasOff), _))) => Err(factor_off()),
            Ok(Ok((Some(FactorTaken::Refused(why)), _))) => Err(refused(&state, attempt, why)),
            Ok(Ok((None, _))) => Err(too_late()),
            Ok(Err(error)) => Err(Problem::store(failed, &error)),
            Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
        }
    };
    proof::ended(auth::to_its_end(work).await)?
}

pub(super) const UNREAD: &str = "Whether a second factor is on could not be read";

/// The proof in `body`, before any hash of a password.
pub(super) fn asked(headers: &HeaderMap, body: &[u8], takes: Takes) -> Result<Read, Problem> {
    // No body is a body with no proof.
    if body.is_empty() {
        return Err(proof::needed());
    }
    let asked: ProofAlone = crate::problem::secret_json_of(headers, body)?;
    proof::read(asked.proof.ok_or_else(proof::needed)?, takes)
}

/// The write begins now and outlasts the request, so the answer at the end of the bound is `late` and not a bare 503.
/// The task of the write looks at the bound itself, because it can wait for its thread.
pub(super) fn begins(
    bound: Option<axum::Extension<RequestBound>>,
    late: fn() -> Response,
) -> Option<RequestBound> {
    let axum::Extension(bound) = bound?;
    bound.answer_late_with(late);
    Some(bound)
}

/// The answer where the write found that the proof does not hold any more.
pub(super) fn refused(state: &ApiState, attempt: Attempt, why: PasswordWrite) -> Problem {
    match why {
        PasswordWrite::FactorOn => attempt.factor_on(state),
        PasswordWrite::CodeUsed => attempt.code_used(state),
        // The password was right for the verifier it was checked against, so this is no guess.
        PasswordWrite::Moved | PasswordWrite::Done => proof::moved(),
    }
}

/// The answer of a request that ended before its write began.
pub(super) fn too_late() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "out-of-time",
        "The request ran out of time",
        "the request took too long before its write began, so nothing changed. Send it again",
    )
}

fn factor_off() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "factor-off",
        "No second factor is on",
        "the account has no second factor that is on, so nothing changed",
    )
}

fn no_account() -> Problem {
    Problem::not_found("there is no such account")
}

/// The answer of a request that ended while its write ran.
pub(super) fn uncertain(detail: &str) -> Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        detail,
    )
    .into_response()
}

fn codes_late() -> Response {
    uncertain(
        "the write of the new recovery codes did not end in time, and it can still end. The old codes can be gone, so \
         make new codes again with the next code of your phone",
    )
}

fn off_late() -> Response {
    uncertain(
        "the write did not end in time, and it can still end. Read the session or the list of the accounts again: \
         `second_factor_since` is absent where the second factor is off",
    )
}
