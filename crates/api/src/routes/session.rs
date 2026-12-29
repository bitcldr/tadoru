//! The routes of `/api/session`: a login, the read of the session, and a logout.

use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse};
use tadoru_core::UnixSeconds;

use super::accounts::forgetting;
use super::code::{self, Judge, Judged, Refused, Right, Takes, Whence};
use super::login::{
    ABSENT_VERIFIER, FACTOR_UNREAD, busy_hashing, factor_refused, factor_unread,
    factor_unread_again, failed_login, is_weaker, renew_weaker, waiting_to_hash,
};
use super::{AccountRole, Identity, now_seconds};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// What a login is asked for.
// Its `Debug` shows neither the name nor the password, and no code.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Login {
    /// The name the account logs in with.
    pub user: String,
    /// The password. A wrong one costs the same time as a name that does not exist.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String)]
    pub password: tadoru_core::Secret,
    /// The code of the second factor, where the account has one: the six digits that the app on your phone shows, or
    /// a recovery code. Spaces and `-` in it count for nothing. Each code works once. An account with no second
    /// factor ignores it.
    #[serde(default, deserialize_with = "crate::secret_decode::optional_secret")]
    #[schema(value_type = Option<String>, nullable = false, example = "123 456")]
    pub code: Option<tadoru_core::Secret>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Why a login could not be decided, once its account was read.
///
/// A verifier this build cannot read is a damaged row: it is logged, and answered as a wrong
/// password, so the answer does not tell a stranger which names have an account.
#[derive(Debug)]
enum Checked {
    Damaged { account: String, problem: String },
}

/// Log in, and get a session cookie.
///
/// Open: no credentials, because this is where credentials are presented.
#[utoipa::path(
    post,
    path = "/api/session",
    tag = "session",
    security(),
    request_body(content = Login, example = json!({"user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "Logged in, with the cookie set: `__Host-tadoru_session` with `Path=/` and `Secure` on a TCP door, where a second `Set-Cookie` ends an old `tadoru_session`, and `tadoru_session` with `Path=/api` on the socket. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "rights": {"admin": true, "sections": [{"section": "zones", "level": "delete"}, {"section": "blocking", "level": "modify"}, {"section": "clients", "level": "modify"}, {"section": "resolver", "level": "modify"}, {"section": "node", "level": "modify"}, {"section": "cache", "level": "modify"}, {"section": "queries", "level": "delete"}, {"section": "logs", "level": "view"}, {"section": "dns_client", "level": "modify"}, {"section": "history", "level": "modify"}], "zones": []}, "must_enroll": false, "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A `code` that is no code (`invalid-code`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Those are not credentials this server knows. Or: the account changed while the login ran, so log in again. Or: the password is right, and the account has a second factor: the body has no code (`code-needed`), or a wrong or a used one (`code-wrong`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts for that name from this caller. The count is per caller, so one caller cannot lock a name out for another. Or: 100 failed logins or more at that name in the last hour, from every address together, and this address has not logged in with it in the last 30 days. Such an address waits, and an address that has logged in with it does not. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed. The answer names no cause, and the log of the server says why"),
    ),
)]
pub(super) async fn log_in(
    State(state): State<ApiState>,
    whence: Whence,
    headers: HeaderMap,
    crate::problem::SecretBody(asked): crate::problem::SecretBody<Login>,
) -> axum::response::Response {
    let now = UnixSeconds::new(now_seconds());
    // Before anything else and for each name, so this refusal says nothing of an account.
    let code = match code::read(asked.code, "code") {
        Ok(code) => code,
        Err(problem) => return problem.into_response(),
    };
    let name = asked.user.trim().to_string();
    // The caller and the name together, rather than the name alone. A limiter keyed on the
    // name is a way to lock somebody out: ten wrong passwords for a name you do not own
    // refuse that name to whoever does. The kernel says which uid asked and a caller cannot
    // claim one, so a guess costs the guesser their own bucket. Found by review.
    //
    // The kernel's word rather than the decision `FromSocket` carries. That decision holds two
    // uids, and the group an operator grants this socket to is larger, so keying on it left
    // every other member of the group sharing one bucket per name. Review found that as well.
    //
    // A connection whose uid nothing could read shares one bucket per name, which is what every
    // caller did before. On a TCP door the client of `Remote` takes the place of the uid, with
    // the keys of its address as well.
    let address = whence.client.0;
    let guessing = match (address, whence.uid) {
        (Some(_), _) => format!("user {name}"),
        (None, Some(uid)) => format!("uid:{uid} {name}"),
        (None, None) => format!("unknown {name}"),
    };
    // A check before the wait, so a stranger past a limit costs no hash, and the reservation
    // after it, so the logins that wait hold no room of the tries in flight.
    let keys = crate::auth::Key::of(crate::auth::Class::Login, address, &guessing);
    if let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }

    // One read, of one row. The role and the verifier are the same object now,
    // so a login cannot see one of them and miss the other. It goes through the
    // places of the reads before the permit of the hash, so a stalled store answers 503 and
    // holds no permit of the hash. Every name is read, so the time tells nothing.
    let user = name.clone();
    let read = auth::read(&state, move |store| {
        let account = store.account_named(&user)?;
        let id = account.as_ref().map_or("", |account| account.id.as_str());
        let unread = factor_unread(store, id);
        Ok::<_, state::StoreError>((account, unread))
    });
    let (account, unread) = match read.await {
        Ok(Ok(read)) => read,
        // A stranger reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(target: "api::routes", detail = %problem.detail, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
    };
    // Past the count of an hour of its account over every address, a login waits unless its
    // prefix logged in to that account lately. A name with no account waits by a count of its
    // own, so the answer tells nothing of which names are real. Before the permit, so a refusal
    // costs no hash, and after the read, which every name takes, so the time tells nothing either.
    if let Err(problem) = state
        .attempts
        .account_open(named(account.as_ref(), &name), address)
    {
        return problem.into_response();
    }
    let password = asked.password;
    // A permit before the hash, because argon2id asks for 19 MiB each time and a
    // caller can start as many logins as they like. Found by review.
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    // Again with the permit: the count can pass while a login waits for it, for up to 5 seconds,
    // and a verdict from before the wait would let each login of a queue hash.
    if let Err(problem) = state
        .attempts
        .account_open(named(account.as_ref(), &name), address)
    {
        return problem.into_response();
    }
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };
    let agent = headers.get(header::USER_AGENT).cloned();
    let work = Tried {
        state,
        whence,
        agent,
        name,
        password,
        code,
        now,
        account,
        unread,
        permit,
        attempt,
    };
    match auth::to_its_end(work.answered()).await {
        Ok(answer) => answer,
        Err(error) => {
            tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "a login did not come to its end");
            failed_login("The login could not be finished").into_response()
        }
    }
}

/// A login that holds a place of the hash and its place in the counts.
struct Tried {
    state: ApiState,
    whence: Whence,
    /// The `User-Agent` of the request.
    agent: Option<axum::http::HeaderValue>,
    name: String,
    password: tadoru_core::Secret,
    code: Option<tadoru_core::totp::LoginCode>,
    now: UnixSeconds,
    account: Option<state::Account>,
    /// Whether the first look did not read if a second factor is on.
    unread: bool,
    permit: tokio::sync::OwnedSemaphorePermit,
    attempt: auth::Reservation,
}

impl Tried {
    /// Check the password, judge the code and start the session. One task runs it to its end, so what it counts and
    /// writes does not depend on whether the caller waits for the answer.
    async fn answered(self) -> axum::response::Response {
        let Self {
            state,
            whence,
            agent,
            name,
            password,
            code,
            now,
            account,
            unread,
            permit,
            attempt,
        } = self;
        let Whence { client, door, uid } = whence;
        let address = client.0;
        // The id and the name of the stored account, which the count of the account and the line of
        // a failed login name. The typed name is text of the caller, so the line never holds it.
        let stored = account
            .as_ref()
            .map(|found| (found.id.clone(), found.name.clone()));
        // For the log alone. The answer and its time are those of a wrong password.
        let off = account
            .as_ref()
            .is_some_and(|found| found.disabled_at.is_some());
        // The permit comes back with the verdict, and the login holds it until the count of the
        // account has the failure. So the logins at one account that pass the count are no more than
        // the hashes that run at once. A request that ends while it hashes still holds it in the task.
        let store = std::sync::Arc::clone(&state.auth);
        let checked = tokio::task::spawn_blocking(move || {
            let id = account
                .as_ref()
                .map_or_else(String::new, |account| account.id.clone());
            let verdict = check_password(&password, account);
            // Only a new hash after the login needs the password again. In every other case it ends here.
            let is_wanted = matches!(&verdict, Ok(Some(good)) if is_weaker(good));
            let password = is_wanted.then_some(password);
            (verdict, factor_unread_again(&store, &id), permit, password)
        })
        .await;
        let (checked, late, permit, password) = match checked {
            Ok((verdict, late, permit, password)) => (Ok(verdict), late, Some(permit), password),
            Err(error) => (Err(error), true, None, None),
        };

        let account = match checked {
            Ok(Ok(account)) => account,
            // Logged here, answered below as a wrong password. The name is the stored row's, and the
            // typed name is in no line.
            Ok(Err(Checked::Damaged { account, problem })) => {
                tracing::error!(
                    target: "api::routes",
                    %account,
                    %problem,
                    "a stored password verifier is not one this build can read"
                );
                None
            }
            Err(error) => {
                tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the account of a login could not be read");
                return failed_login("The account could not be read").into_response();
            }
        };

        // The one refusal of a login that proves nobody: the count, the line and the answer. The try stays open until
        // the write of the session, because the write can still find a second factor that came on after the read.
        let refuse = |attempt: auth::Reservation, reason: Option<&str>| {
            attempt.failed();
            let stored = stored
                .as_ref()
                .map(|(id, name)| (id.as_str(), name.as_str()));
            crate::auth::login_failed(&state, stored);
            if stored.is_none() {
                state.attempts.name_failed(&name);
            }
            // The client on a TCP door, and the uid on the socket. Never the password, and never
            // the typed name: the name of the stored account where the login found one, and "an
            // unknown name" where it found none.
            tracing::info!(
                target: "api::routes",
                ?door,
                client = address.map(tracing::field::display),
                uid,
                user = stored.map_or("an unknown name", |(_, name)| name),
                reason,
                "a login failed"
            );
            refused_login().into_response()
        };
        let Some(account) = account.filter(|account| account.can_log_in()) else {
            let answer = refuse(attempt, off.then_some("the account is off"));
            drop(permit);
            return answer;
        };
        if unread || late {
            factor_refused(&account.name);
            let answer = refuse(attempt, Some(FACTOR_UNREAD));
            drop(permit);
            return answer;
        }
        drop(permit);

        // Before the session is made, so rights that do not read leave no session that nobody holds.
        let read = auth::read(&state, {
            let id = account.id.clone();
            move |store| {
                let whole = store.account_rights(&id, UnixSeconds::new(now_seconds()))?;
                // The role of the same read, so the two never say different things.
                Ok(whole
                    .filter(|whole| whole.account.disabled_at.is_none())
                    .map(|whole| (whole.account.role, whole.rights())))
            }
        });
        let (role, rights) = match read.await {
            Ok(Ok(Some(found))) => found,
            // The account went or was turned off since the password was checked.
            Ok(Ok(None)) => return refused_login().into_response(),
            Ok(Err(error)) => {
                auth::rights_unread(&state, &account.id, &error);
                return failed_login("The session could not be started").into_response();
            }
            // The 503 of a store that is busy says to come again. Any other failure is the server's own.
            Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
                return problem.into_response();
            }
            Err(_) => {
                tracing::error!(target: "api::routes", "the read of the rights of a login stopped before its answer");
                return failed_login("The session could not be started").into_response();
            }
        };

        let (presented, whole) = tadoru_core::Presented::generate();
        let csrf = tadoru_core::Secret::generate(32);
        let session = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: account.id.clone(),
            csrf: csrf.expose().to_string(),
            created_at: now,
            expires_at: UnixSeconds::new(now.value().saturating_add(auth::SESSION_LIFETIME)),
        };
        // Only while the account is on and has the mark that this login read with the verifier. A
        // password reset can land between the hash above and this write, and it deletes
        // the sessions: without the check, this then writes one made with the password the
        // reset replaced. Found by review.
        let Some(verifier) = account.verifier.as_deref() else {
            return refused_login().into_response();
        };
        let judge = Judge::new(&state, code);
        let judged = match judge.judged(&state, &account).await {
            Ok(judged) => judged,
            Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
                return problem.into_response();
            }
            Err(_) => {
                tracing::error!(target: "api::routes", "the judge of the code of a login stopped before its verdict");
                return failed_login("The session could not be started").into_response();
            }
        };
        let right = match judged {
            Judged::NoFactor => None,
            Judged::Right(right) => Some(right),
            Judged::Refused(why) => {
                return why
                    .answer(
                        &state,
                        attempt,
                        (&account.id, &account.name),
                        whence,
                        (None, Takes::Either),
                    )
                    .into_response();
            }
            Judged::Unread => {
                factor_refused(&account.name);
                return refuse(attempt, Some(FACTOR_UNREAD));
            }
        };
        // The write below refuses a login with no code where a factor is on, so one that needed none has none.
        let has_factor = right.is_some();
        let started = {
            let auth = std::sync::Arc::clone(&state.auth);
            let session = session.clone();
            let mark = account.mark.clone();
            let agent = agent.as_ref().map(|value| value.as_bytes());
            let came =
                state::LoginFrom::new(address, uid, agent, || UnixSeconds::new(now_seconds()));
            tokio::task::spawn_blocking(move || begun(&auth, &mark, right, &session, came)).await
        };
        let after;
        match started {
            // The prefix counts as one that logged in only once the session is there: a password
            // changed meanwhile, or a store that failed, gives it nothing.
            Ok(Ok(Begun::Done(codes))) => {
                after = codes;
                attempt.succeeded();
                state
                    .attempts
                    .account_succeeded(&account.id, verifier, address);
            }
            Ok(Ok(Begun::Unread)) => {
                factor_refused(&account.name);
                return refuse(attempt, Some(FACTOR_UNREAD));
            }
            Ok(Ok(Begun::Refused(refused))) => {
                return refused
                    .answer(
                        &state,
                        attempt,
                        (&account.id, &account.name),
                        whence,
                        (None, Takes::Either),
                    )
                    .into_response();
            }
            Ok(Ok(Begun::Moved)) => {
                // One that is off answers as at the check of the password, so the answer tells nothing.
                let id = account.id.clone();
                let read = auth::read(&state, move |store| store.account(&id)).await;
                if !matches!(read, Ok(Ok(Some(now))) if now.disabled_at.is_none()) {
                    return refused_login().into_response();
                }
                return Problem::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "That account was changed while you were logging in",
                    "log in again",
                )
                .into_response();
            }
            Ok(Err(error)) => {
                tracing::error!(target: "api::routes", %error, "the session of a login could not be started");
                return failed_login("The session could not be started").into_response();
            }
            Err(error) => {
                tracing::error!(target: "api::routes", error = %crate::problem::ended(&error), "the task that starts the session of a login did not finish");
                return failed_login("The session could not be started").into_response();
            }
        }
        let wrong_codes_before = after.as_ref().map(|codes| codes.wrong_before);
        let factor = after.and_then(|codes| codes.factor);
        // Housekeeping, not enforcement: the read refuses an expired session, and this
        // keeps the table from growing for ever.
        // The sessions that have run out, on the way past. Not worth its own request and
        // not worth the request thread either.
        {
            let auth = std::sync::Arc::clone(&state.auth);
            tokio::task::spawn_blocking(move || {
                let _ = auth.prune_sessions(now);
            });
        }

        // The whole login is good, its code too.
        if let Some(password) = password {
            renew_weaker(&state, &account, password);
        }

        let must_enroll = !has_factor && auth::factor_rule::asks(&state, &rights);
        let rights = match must_enroll {
            true => tadoru_core::rights::Rights::default(),
            false => rights,
        };
        // On a TCP door the cookie of an older release, `tadoru_session`, goes too: it counts for
        // nothing there, and the browser would keep sending it.
        let cookies = std::iter::once(auth::session_cookie(
            door,
            whole.expose(),
            auth::SESSION_LIFETIME,
        ))
        .chain(auth::old_cookie_ended(door))
        .map(|cookie| (header::SET_COOKIE, cookie));
        (
            AppendHeaders(cookies),
            [(header::VARY, String::from("Cookie"))],
            Json(Identity {
                id: account.id,
                user: account.name,
                role: AccountRole::from(role),
                rights: Some(super::EffectiveRights::of(&rights)),
                must_enroll: Some(must_enroll),
                csrf: Some(csrf.expose().to_string()),
                expires_at: Some(session.expires_at),
                wrong_codes_before,
                second_factor_since: factor.map(|factor| factor.since),
                recovery_codes_left: factor.map(|factor| factor.recovery_codes_left),
            }),
        )
            .into_response()
    }
}

/// What became of the session of a login whose password was right.
enum Begun {
    /// It is there. The codes of the account, where it has a second factor.
    Done(Option<CodesAfter>),
    /// The account changed during the login.
    Moved,
    /// Whether a second factor is on does not read, or one came on after the judge.
    Unread,
    Refused(Refused),
}

/// What a good login says of the codes.
struct CodesAfter {
    wrong_before: u32,
    /// `None` where the read failed, which costs the login nothing.
    factor: Option<state::FactorOn>,
}

/// Start the session of a login, which uses its right code up. The password was right under `mark`.
fn begun(
    auth: &state::AuthStore,
    mark: &state::AccountMark,
    right: Option<Right>,
    session: &state::Session,
    came: state::LoginFrom,
) -> Result<Begun, state::StoreError> {
    let stands = state::LoginStands::new(mark, right.as_ref().map(|right| &right.checked));
    let written = auth.start_session(session, stands, came)?;
    Ok(match (written, right) {
        (state::PasswordWrite::Done, right) => Begun::Done(right.map(|right| CodesAfter {
            wrong_before: right.counted.done(),
            factor: auth
                .factor_on(&session.account)
                .unwrap_or_else(|error| {
                    tracing::error!(target: "api::routes", %error, "the second factor of an account could not be read for the answer of its login");
                    None
                }),
        })),
        (state::PasswordWrite::CodeUsed, Some(right)) => {
            Begun::Refused(right.counted.used_before())
        }
        (state::PasswordWrite::Moved, _) => Begun::Moved,
        (state::PasswordWrite::FactorOn | state::PasswordWrite::CodeUsed, _) => Begun::Unread,
    })
}

/// The one answer to a login that proves nobody.
fn refused_login() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Those are not credentials this server knows",
        "the name or the password is wrong",
    )
}

/// Whom a login names: the stored `account` with the verifier that the login read, or `name`
/// where no account has it.
fn named<'a>(account: Option<&'a state::Account>, name: &'a str) -> auth::Named<'a> {
    account.map_or(auth::Named::Nobody(name), |found| auth::Named::Account {
        id: &found.id,
        verifier: found.verifier.as_deref(),
    })
}

/// Whether `password` is the one of `account`, by a full hash in every case. The account where it
/// matched, and `None` where it did not.
fn check_password(
    password: &tadoru_core::Secret,
    account: Option<state::Account>,
) -> Result<Option<state::Account>, Checked> {
    // A name with no account, or an account with no password, is hashed against a
    // verifier of our own, so the answer takes as long as a real one. Without
    // this, a name that does not exist answers at once and a probe learns which
    // names do.
    let verifier = account
        .as_ref()
        .and_then(|account| account.verifier.clone())
        .unwrap_or_else(|| ABSENT_VERIFIER.clone());
    // A verifier this build cannot read is a damaged row, not a wrong password, and the
    // operator must learn of it, so the cause goes to the log. The caller gets the answer
    // of a wrong password, because a different one tells a stranger which names have an
    // account. The password is then checked against the verifier of our own, so the
    // damage costs a full hash and the time does not tell either.
    let matched = match tadoru_core::verify_password(password, &verifier) {
        Ok(matched) => matched,
        Err(problem) => {
            let _ = tadoru_core::verify_password(password, &ABSENT_VERIFIER);
            return Err(Checked::Damaged {
                account: account.map(|account| account.name).unwrap_or_default(),
                problem: problem.to_string(),
            });
        }
    };
    Ok(account.filter(|_| matched))
}

/// The session of the cookie, read back, so a page that reloads keeps its session.
///
/// Role: any role, with a session cookie. The read does not move the end of the session. A bearer
/// token is refused, because it has no session, and the socket proves nobody here.
#[utoipa::path(
    get,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `__Host-tadoru_session=<id>.<secret>` on a TCP door and `tadoru_session=<id>.<secret>` on the socket. Each door reads its own name alone. This route is for a cookie only"),
    ),
    responses(
        (status = 200, body = Identity, description = "The session of the cookie, with its forgery token and its end. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "rights": {"admin": true, "sections": [{"section": "zones", "level": "delete"}, {"section": "blocking", "level": "modify"}, {"section": "clients", "level": "modify"}, {"section": "resolver", "level": "modify"}, {"section": "node", "level": "modify"}, {"section": "cache", "level": "modify"}, {"section": "queries", "level": "delete"}, {"section": "logs", "level": "view"}, {"section": "dns_client", "level": "modify"}, {"section": "history", "level": "modify"}], "zones": []}, "must_enroll": false, "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route reads a cookie's session. Or: the request carries the session cookie of its door more than once (`two-session-cookies`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session: no cookie, a cookie this server does not know, or a session that ended"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed"),
    ),
)]
pub(super) async fn read_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let auth::CurrentSession {
        caller,
        session,
        must_enroll,
    } = match auth::current_session(&state, &headers, client, now_seconds).await {
        Ok(found) => found,
        Err(problem) => return problem.into_response(),
    };
    // One that has to enroll has no factor. A second read can find the one of an enrollment that came between.
    let factor = if must_enroll {
        None
    } else {
        let id = caller.id.clone();
        match auth::read(&state, move |store| store.factor_on(&id)).await {
            Ok(Ok(factor)) => factor,
            // Never the answer of an account with no factor.
            Ok(Err(error)) => {
                return Problem::storage("The second factor could not be read", error)
                    .into_response();
            }
            Err(problem) => return problem.into_response(),
        }
    };
    (
        [(header::VARY, "Cookie")],
        Json(Identity {
            id: caller.id,
            user: caller.name,
            role: AccountRole::from(caller.role),
            rights: Some(super::EffectiveRights::of(&caller.rights)),
            must_enroll: Some(must_enroll),
            csrf: Some(session.csrf),
            expires_at: Some(session.expires_at),
            wrong_codes_before: None,
            second_factor_since: factor.map(|factor| factor.since),
            recovery_codes_left: factor.map(|factor| factor.recovery_codes_left),
        }),
    )
        .into_response()
}

/// End this session.
///
/// Role: any role, and your own session only. For a cookie rather than a bearer
/// token.
#[utoipa::path(
    delete,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `__Host-tadoru_session=<id>.<secret>` on a TCP door and `tadoru_session=<id>.<secret>` on the socket. Each door reads its own name alone. This route is for a cookie only"),
        ("x-csrf-token" = String, Header, description = "The forgery token the login answered with. Required here, because another site must not be able to log somebody out"),
    ),
    responses(
        (status = 204, description = "The session is over"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route ends a cookie's session. Or: the request carries the session cookie of its door more than once (`two-session-cookies`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session to end"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The session's forgery token is missing or wrong"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Ending the session failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn log_out(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Not `writer`: ending your own session is not a configuration change, and a
    // viewer who could not log out would be a viewer who cannot stop being logged
    // in. It still needs the forgery token, because another site must not be able
    // to log somebody out. Found by review.
    let caller = match auth::writer(&state, &headers, client, Needs::Own, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if caller.how != auth::How::Session {
        return auth::not_a_session().into_response();
    }

    if let Some(id) = auth::session_id(door, &headers)
        && let Err(error) = forgetting(&state, &id, caller.acting.client()).await
    {
        return Problem::storage("Ending the session failed", error).into_response();
    }
    // The cookie goes as well, or the browser keeps sending one that is dead, and so does the
    // cookie of an older release on a TCP door.
    let cookies = std::iter::once(auth::session_cookie(door, "", 0))
        .chain(auth::old_cookie_ended(door))
        .map(|cookie| (header::SET_COOKIE, cookie));
    (StatusCode::NO_CONTENT, AppendHeaders(cookies)).into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "account_failures_tests.rs"]
mod account_failures_tests;

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "off_tests.rs"]
mod off_tests;
