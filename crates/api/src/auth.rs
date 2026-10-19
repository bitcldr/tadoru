//! Who is calling, and what they are allowed to do.
//!
//! One place, called in the first lines of every handler. A handler that decided for
//! itself would be a handler somebody could add without deciding, and the one that
//! forgets is the one that matters.
//!
//! Not before the handler, and the difference is worth being exact about: axum parses the
//! path, the query and the body first, so a request nothing can parse is refused for that
//! before this runs. The order discloses nothing, because the routes are in a schema
//! document anybody can read. Found by review.
//!
//! Two ways in. A program sends `Authorization: Bearer <id>.<secret>`. A browser
//! sends a session cookie and, for anything that changes something, a header
//! carrying the session's forgery token. The difference is not decoration: a
//! browser sends a cookie whether or not the page meant to, so a cookie alone
//! lets another site make a request in this user's name.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode, header};
use state::TokenKind;
use tadoru_core::{Presented, Role, Secret, token_matches};

use crate::ApiState;
use crate::problem::Problem;

/// The cookie a logged-in browser sends.
pub const COOKIE: &str = "tadoru_session";

/// The header a page echoes the session's forgery token in.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// How long a session lasts.
///
/// Eight hours: a working day, and not a browser tab left open for a month.
pub const SESSION_LIFETIME: i64 = 8 * 60 * 60;

/// How long the setup token lasts (ADR-008).
pub const SETUP_LIFETIME: i64 = 24 * 60 * 60;

/// Who is calling.
#[derive(Debug, Clone)]
pub struct Caller {
    /// Which account, by identifier. What a change is recorded against, because a
    /// name can be renamed and the identifier cannot (ADR-021).
    pub id: String,
    /// The name the account has right now, for a message and for the audit row.
    pub name: String,
    pub role: Role,
    /// How they proved it, which decides whether a forgery token is needed.
    pub how: How,
}

/// What proved the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// A bearer token, which a browser does not send by itself.
    Token,
    /// A session cookie, which a browser does send by itself.
    Session,
    /// The kernel, about a connection on the socket. No account behind it: this is
    /// the uid the server runs as, asking the server to do what it could do offline
    /// (`06-config-cli.md`).
    Local,
}

impl Caller {
    /// Refuse unless this caller may change the configuration.
    pub fn may_write(&self) -> Result<(), Problem> {
        if self.role.may_write() {
            return Ok(());
        }
        Err(Problem::forbidden(format!(
            "{} is a {} and changing the configuration needs {} or {}",
            self.name,
            self.role.label(),
            Role::Admin.label(),
            Role::Operator.label()
        )))
    }

    /// Refuse unless this caller may change who exists.
    pub fn may_manage_accounts(&self) -> Result<(), Problem> {
        if self.role.may_manage_accounts() {
            return Ok(());
        }
        Err(Problem::forbidden(format!(
            "{} is a {} and changing who exists needs {}",
            self.name,
            self.role.label(),
            Role::Admin.label()
        )))
    }
}

/// The local caller on this connection, when the accept loop accepted one.
///
/// An extractor rather than an argument threaded through the router, because the
/// decision belongs to one connection and not to the process. It cannot fail: a
/// request that arrived without one holds `None`, which is every request over a
/// listener that is not this crate's socket and every request a test builds.
#[derive(Debug, Clone, Copy)]
pub struct FromSocket(pub Option<crate::Local>);

/// The uid of the caller on this connection, trusted for nothing.
///
/// [`FromSocket`] answers with a decision, and this answers with the kernel's word. Only
/// the failed-attempt limiter reads it: it has to tell two callers apart without acting
/// for either of them.
#[derive(Debug, Clone, Copy)]
pub struct FromPeer(pub Option<crate::Peer>);

impl<S> axum::extract::FromRequestParts<S> for FromPeer
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<crate::Peer>().copied()))
    }
}

impl<S> axum::extract::FromRequestParts<S> for FromSocket
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<crate::Local>().copied()))
    }
}

/// Who is calling, when a change to the configuration may come from the socket.
///
/// A credential wins over the kernel's word. Somebody who sends a token means to act
/// as that account, and answering as `uid:998` instead would put the wrong name in the
/// audit row. So this only looks at the connection when no credential arrived at all.
///
/// The role is `operator`: enough to change the configuration and to roll back, and
/// not enough to touch who exists. The command line has `tadoru accounts` for that,
/// which writes `auth.sqlite` directly. Making this an administrator would hand every
/// local process in the service uid the accounts as well, for no workflow that needs
/// it.
pub fn writer_or_socket(
    state: &ApiState,
    headers: &HeaderMap,
    local: FromSocket,
    now: i64,
) -> Result<Caller, Problem> {
    match local.0 {
        Some(local) if !presented(headers) => Ok(Caller {
            id: local.actor(),
            name: local.actor(),
            role: Role::Operator,
            how: How::Local,
        }),
        _ => writer(state, headers, now),
    }
}

/// Who is calling, for a read that may come from the socket.
pub fn reader_or_socket(
    state: &ApiState,
    headers: &HeaderMap,
    local: FromSocket,
    now: i64,
) -> Result<Caller, Problem> {
    match local.0 {
        Some(local) if !presented(headers) => Ok(Caller {
            id: local.actor(),
            name: local.actor(),
            role: Role::Operator,
            how: How::Local,
        }),
        _ => reader(state, headers, now),
    }
}

/// Whether this request carries a credential at all, readable or not.
///
/// The header being there is the caller's intent. A token this build cannot parse is a
/// token somebody meant to use, and answering as `uid:998` instead would act as the
/// wrong identity and record the wrong actor. So a malformed credential is refused by
/// the credential path rather than passed over. Found by review.
///
/// Every `Cookie` header counts, as [`cookie`] reads every one, and the name of the session
/// cookie is matched whole, as there. A header that is not text counts too: it can hold the
/// session, and the credential path then refuses it. Review found a session in a second `Cookie`
/// header passed over for the kernel's word.
fn presented(headers: &HeaderMap) -> bool {
    headers.contains_key(axum::http::header::AUTHORIZATION)
        || headers
            .get_all(axum::http::header::COOKIE)
            .iter()
            .any(|value| match value.to_str() {
                // The name with no `=` counts too: a session cookie with no value is a credential
                // that arrived, and the credential path refuses it. Review found it passed over.
                Ok(text) => text.split(';').any(|pair| {
                    pair.split_once('=').map_or(pair, |(name, _)| name).trim() == COOKIE
                }),
                Err(_) => true,
            })
}

/// Who is calling, for a request that reads.
///
/// The store is read on this thread, and that is deliberate. It is one indexed
/// row from a small database, and moving it to a blocking thread would put a task
/// handover in front of every request to save nothing. The slow part of
/// authentication is the password hash, which is only on the login path and does
/// go to a blocking thread.
pub fn reader(state: &ApiState, headers: &HeaderMap, now: i64) -> Result<Caller, Problem> {
    caller(state, headers, now, Changes::No)
}

/// Who is calling, for a request that changes something.
///
/// Two things follow from changing something: a session has to echo its forgery
/// token, and the role has to be one that may write. Both are here rather than in
/// each handler, because a handler that forgets one of them looks exactly like a
/// handler that does not need it.
pub fn writer(state: &ApiState, headers: &HeaderMap, now: i64) -> Result<Caller, Problem> {
    let caller = caller(state, headers, now, Changes::Yes)?;
    caller.may_write()?;
    Ok(caller)
}

/// Who is calling, for a request that changes only their own credentials.
///
/// Logging out, making a token that acts as you, revoking one of yours. None of
/// these is a configuration change, so none of them needs a role that may write: a
/// viewer who could not log out would be a viewer who cannot stop being logged in.
/// A session still has to echo its forgery token, because another site must not be
/// able to log somebody out. Found by review.
pub fn self_service(state: &ApiState, headers: &HeaderMap, now: i64) -> Result<Caller, Problem> {
    caller(state, headers, now, Changes::Yes)
}

/// Whether the request being authenticated changes something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Changes {
    Yes,
    No,
}

fn caller(
    state: &ApiState,
    headers: &HeaderMap,
    now: i64,
    changes: Changes,
) -> Result<Caller, Problem> {
    let (id, how) = if let Some(presented) = bearer(headers) {
        (from_token(state, &presented, now)?, How::Token)
    } else if let Some(presented) = cookie(headers) {
        (
            from_session(state, &presented, headers, now, changes)?,
            How::Session,
        )
    } else {
        return Err(unauthenticated(
            "this request carries no credentials. Send Authorization: Bearer with \
             an API token, or log in for a session cookie",
        ));
    };

    // One read, of one row. The name, the role and what proved the identity are one
    // object now (ADR-021), so this cannot see a role from one place and a
    // credential from another. The earlier design read the role from the published
    // configuration and the credential from the store, and a token whose account had
    // been renamed in between named nobody.
    let Some(account) = state
        .auth
        .account(&id)
        .map_err(|error| Problem::storage("The account could not be read", error))?
    else {
        // The row is gone and the credential that pointed at it should have gone
        // with it, by the cascade. Refusing rather than trusting the cascade, because
        // this is the check that decides whether a request acts.
        return Err(unauthenticated(
            "that credential names an account this server does not have",
        ));
    };
    Ok(Caller {
        id: account.id,
        name: account.name,
        role: account.role,
        how,
    })
}

/// Which account a bearer token acts as.
fn from_token(state: &ApiState, presented: &Presented, now: i64) -> Result<String, Problem> {
    state.attempts.allow(&presented.id)?;

    let refuse = || unauthenticated("that API token is not one this server knows");
    let Some(token) = state
        .auth
        .token(&presented.id)
        .map_err(|error| Problem::storage("The token could not be read", error))?
    else {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    };

    // Every reason to refuse gives the same answer. Saying "expired" rather than
    // "unknown" tells somebody probing that the identifier was real.
    let usable = token.kind == TokenKind::Api
        && token.usable_at(now)
        && token_matches(&presented.secret, &token.verifier);
    if !usable {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    }

    let Some(account) = token.account else {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    };
    state.attempts.succeeded(&presented.id);
    Ok(account)
}

/// Which account a session cookie belongs to, with the forgery check.
fn from_session(
    state: &ApiState,
    presented: &Presented,
    headers: &HeaderMap,
    now: i64,
    changes: Changes,
) -> Result<String, Problem> {
    state.attempts.allow(&presented.id)?;

    let refuse = || unauthenticated("that session is not one this server knows, or it has ended");
    let Some(session) = state
        .auth
        .session(&presented.id)
        .map_err(|error| Problem::storage("The session could not be read", error))?
    else {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    };
    if !session.usable_at(now) || !token_matches(&presented.secret, &session.verifier) {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    }

    // The forgery token, for anything that changes something. A read is not
    // protected by it, because a read another site provokes tells that site
    // nothing: it cannot see the answer.
    if changes == Changes::Yes {
        let echoed = headers
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(Secret::new);
        let matches = echoed.is_some_and(|echoed| echoed == Secret::new(session.csrf.clone()));
        if !matches {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "forgery-token",
                "This request needs the session's forgery token",
                format!(
                    "a cookie is sent by the browser whether or not the page meant \
                     to, so a change made with one has to echo the token the login \
                     answered with, in the {CSRF_HEADER} header"
                ),
            ));
        }
    }
    state.attempts.succeeded(&presented.id);
    Ok(session.account)
}

/// The token in `Authorization: Bearer`, when there is one.
fn bearer(headers: &HeaderMap) -> Option<Presented> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    Presented::parse(token.trim())
}

/// The session in the cookie, when there is one.
///
/// Parsed by hand rather than with a cookie library: this reads one name out of
/// one header, and the library would arrive with a middleware stack for it.
fn cookie(headers: &HeaderMap) -> Option<Presented> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            if name.trim() == COOKIE {
                return Presented::parse(value.trim());
            }
        }
    }
    None
}

/// The identifier of the session in the cookie, when there is one.
pub fn session_id(headers: &HeaderMap) -> Option<String> {
    cookie(headers).map(|presented| presented.id)
}

/// The one answer every failure to authenticate gives.
fn unauthenticated(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know who you are",
        detail,
    )
}

/// How many failures one identifier gets before it waits.
const FAILURES: u32 = 10;

/// The window failures are counted in.
const WINDOW: Duration = Duration::from_secs(60);

/// The most identifiers to remember at once.
///
/// A caller chooses the identifiers, so this map is memory somebody else decides
/// the size of. Past this the oldest entries go: forgetting a count lets an
/// attacker keep guessing, and running out of memory lets them stop the server.
const TRACKED: usize = 4096;

/// The longest key this map holds.
///
/// The count is bounded and the keys were not, so `TRACKED` entries of a key the
/// caller chose the length of is still memory somebody else decides the size of. A
/// login carries a user name, which this server refuses past 64 characters, and a
/// token carries an identifier, which it refuses past 64 as well. A login's key also
/// carries the caller's uid in front of the name, and `4294967295` with a separator
/// is eleven characters more. So nothing this server accepts reaches this bound.
/// Found by review, twice: once for the bound, and once for a prefix that pushed a
/// long name over it and into the shared bucket below.
const KEY_LONGEST: usize = 96;

/// What a key too long to hold is counted under.
///
/// One bucket for all of them rather than one each. Every such key belongs to a
/// credential this server would refuse anyway, so sharing a count makes the limit
/// stricter for those and cannot reach a name a person has.
const TOO_LONG: &str = "\0too-long";

/// The key an attempt is counted under.
fn bucket(key: &str) -> &str {
    if key.len() > KEY_LONGEST {
        TOO_LONG
    } else {
        key
    }
}

/// Failed attempts, counted per identifier.
///
/// Per identifier and not per address, because the only listener is a socket and a
/// socket has no address. The per-address form arrives with the TCP listener,
/// which `09-http-api.md` holds until this file's work is done.
#[derive(Debug, Default)]
pub struct Attempts {
    counted: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Attempts {
    /// Count an attempt, and refuse it when this identifier has had too many.
    ///
    /// Counting on the way **in** rather than on the way out. Checking first and
    /// counting afterwards let a hundred wrong passwords sent at once all pass the
    /// check before any of them was counted, which is a limit of ten that stops
    /// nothing. Found by review.
    ///
    /// A success calls `succeeded`, which forgets the count, so an ordinary person
    /// getting their password right never sees this.
    pub fn allow(&self, key: &str) -> Result<(), Problem> {
        let mut counted = self.locked();
        prune(&mut counted);
        let entry = counted
            .entry(bucket(key).to_string())
            .or_insert((0, Instant::now()));
        if entry.1.elapsed() >= WINDOW {
            *entry = (0, Instant::now());
        }
        if entry.0 >= FAILURES {
            let waiting = WINDOW.saturating_sub(entry.1.elapsed()).as_secs() + 1;
            return Err(Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too-many-attempts",
                "Too many failed attempts",
                format!("wait {waiting} seconds and try again"),
            ));
        }
        entry.0 = entry.0.saturating_add(1);
        Ok(())
    }

    /// Count a failure that `allow` did not already count.
    ///
    /// Kept because a caller reads better for saying what happened, and because a
    /// path that fails without having called `allow` still has to count. Counting
    /// twice for one attempt only makes the limit stricter.
    pub fn failed(&self, key: &str) {
        let mut counted = self.locked();
        prune(&mut counted);
        let entry = counted
            .entry(bucket(key).to_string())
            .or_insert((0, Instant::now()));
        if entry.1.elapsed() >= WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Forget the failures for an identifier that has just succeeded.
    pub fn succeeded(&self, key: &str) {
        self.locked().remove(bucket(key));
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<String, (u32, Instant)>> {
        self.counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Drop what has aged out, and then what matters least, until the map is bounded.
///
/// An identifier that has reached the limit is the last thing to drop. Dropping the
/// oldest first let somebody flush a victim's count by sending failures under
/// thousands of invented identifiers: the victim's entry was the oldest, so it went
/// and the count started again. Found by review.
fn prune(counted: &mut HashMap<String, (u32, Instant)>) {
    counted.retain(|_, (_, since)| since.elapsed() < WINDOW);
    while counted.len() >= TRACKED {
        let Some(least) = counted
            .iter()
            // Below the limit first, and among those the oldest.
            .min_by_key(|(_, (failures, since))| (*failures >= FAILURES, *since))
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        counted.remove(&least);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        headers
    }

    /// A bearer token is read out of the header, in either spelling, and anything
    /// that is not one is not read as one.
    #[test]
    fn a_bearer_token_is_two_halves_of_one_header() {
        let read = bearer(&headers(&[("authorization", "Bearer abc.def")])).expect("a token");
        assert_eq!(read.id, "abc");
        assert_eq!(read.secret, Secret::new("def"));
        assert!(bearer(&headers(&[("authorization", "bearer abc.def")])).is_some());

        for value in [
            "",
            "Basic abc.def",
            "Bearer nodot",
            "Bearer .def",
            "abc.def",
        ] {
            assert!(
                bearer(&headers(&[("authorization", value)])).is_none(),
                "{value:?} was read as a token"
            );
        }
    }

    /// The session cookie is found among others, and a cookie header without it is
    /// not mistaken for one.
    #[test]
    fn the_session_cookie_is_found_among_others() {
        let read = cookie(&headers(&[(
            "cookie",
            "theme=dark; tadoru_session=sid.secret; other=1",
        )]))
        .expect("a session");
        assert_eq!(read.id, "sid");
        assert_eq!(read.secret, Secret::new("secret"));

        assert!(cookie(&headers(&[("cookie", "theme=dark")])).is_none());
        assert!(cookie(&headers(&[("cookie", "tadoru_session=nodot")])).is_none());
    }

    /// A role that cannot write is refused with 403, which says the caller is
    /// known and not allowed. A 404 would hide that difference and a 401 would ask
    /// them to log in again.
    #[test]
    fn a_viewer_cannot_change_anything() {
        let viewer = Caller {
            id: String::from("account-1"),
            name: String::from("v"),
            role: Role::Viewer,
            how: How::Token,
        };
        let problem = viewer.may_write().expect_err("a viewer changes nothing");
        assert_eq!(problem.status, StatusCode::FORBIDDEN.as_u16());
        assert!(problem.detail.contains("viewer"), "{}", problem.detail);

        let operator = Caller {
            role: Role::Operator,
            ..viewer.clone()
        };
        operator.may_write().expect("an operator changes settings");
        operator
            .may_manage_accounts()
            .expect_err("and not who exists");

        let admin = Caller {
            role: Role::Admin,
            ..viewer
        };
        admin.may_write().unwrap();
        admin.may_manage_accounts().unwrap();
    }

    /// Failures are counted per identifier, refused past the limit, and forgotten
    /// when the identifier succeeds.
    #[test]
    fn too_many_failures_wait() {
        let attempts = Attempts::default();

        // `allow` counts the attempt itself, so the limit is reached by trying rather
        // than by reporting a failure afterwards.
        for _ in 0..FAILURES {
            attempts.allow("t1").expect("still allowed");
        }
        let problem = attempts.allow("t1").expect_err("that is enough");
        assert_eq!(problem.status, StatusCode::TOO_MANY_REQUESTS.as_u16());

        // Another identifier is unaffected, which is what "per identifier" means.
        attempts.allow("t2").expect("a different token");

        attempts.succeeded("t1");
        attempts
            .allow("t1")
            .expect("a success forgets the failures");
    }

    /// A success forgets the attempts, so somebody who types their password wrong
    /// twice and then right is not held up.
    #[test]
    fn a_success_forgets_the_attempts() {
        let attempts = Attempts::default();
        for _ in 0..(FAILURES - 1) {
            attempts.allow("t1").expect("still allowed");
        }
        attempts.succeeded("t1");
        for _ in 0..(FAILURES - 1) {
            attempts.allow("t1").expect("the count started again");
        }
    }

    /// A key longer than any credential this server accepts is counted under one
    /// shared bucket, so the map is bounded by its length as well as by its count.
    /// A login carries a user name and a bearer token carries an identifier, and both
    /// arrive before anything has authenticated the caller. Found by review.
    #[test]
    fn a_key_too_long_to_be_a_credential_shares_one_count() {
        let attempts = Attempts::default();
        let long = |n: usize| format!("{}{n}", "a".repeat(KEY_LONGEST));

        for n in 0..FAILURES {
            attempts.failed(&long(n as usize));
        }
        assert_eq!(
            attempts.locked().len(),
            1,
            "each long key kept its own entry"
        );

        // Every key that long is now at the limit, which is stricter and is the point:
        // none of them can be a name or an identifier this server issued.
        attempts
            .allow(&long(999))
            .expect_err("a key that long shares a count that is spent");

        // And a name a person can have is untouched by it.
        attempts.allow("alice").expect("a real name is unaffected");
    }

    /// The map cannot grow without bound, because a caller chooses the keys. And an
    /// identifier that has reached the limit survives the pruning: otherwise
    /// somebody could flush a victim's count with invented identifiers.
    #[test]
    fn the_count_is_bounded_and_keeps_what_matters() {
        let attempts = Attempts::default();
        for _ in 0..FAILURES {
            attempts.failed("victim");
        }
        for n in 0..(TRACKED + 100) {
            attempts.failed(&format!("t{n}"));
        }

        assert!(
            attempts.locked().len() <= TRACKED,
            "it remembered {} identifiers",
            attempts.locked().len()
        );
        attempts
            .allow("victim")
            .expect_err("the victim's count was flushed");
    }
}
