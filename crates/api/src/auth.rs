//! Who is calling, and what they are allowed to do.
//!
//! One place, before any handler runs. A handler that decided for itself would be
//! a handler somebody could add without deciding, and the one that forgets is the
//! one that matters.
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

use ariadne_core::{Presented, Secret, token_matches};
use axum::http::{HeaderMap, StatusCode, header};
use config::Role;
use state::TokenKind;

use crate::ApiState;
use crate::problem::Problem;

/// The cookie a logged-in browser sends.
pub const COOKIE: &str = "ariadne_session";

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
    /// The identity, as `users.toml` spells it.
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
    pub fn may_manage_users(&self) -> Result<(), Problem> {
        if self.role.may_manage_users() {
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
    let (name, how) = if let Some(presented) = bearer(headers) {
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

    // The role comes from the running configuration, not from the store. An
    // identity that was removed from `users.toml` has no role, and a token that
    // still exists for it is not a way in. Found while writing the store: the two
    // halves are deliberately in different places (ADR-012), so this is where they
    // have to meet.
    let snapshot = state.live.snapshot();
    let Some(user) = snapshot.users.get(&name) else {
        return Err(unauthenticated(format!(
            "{name} is not in users.toml, so this credential names nobody"
        )));
    };
    Ok(Caller {
        name,
        role: user.role(),
        how,
    })
}

/// The name a bearer token belongs to.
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

    let Some(user) = token.user else {
        state.attempts.failed(&presented.id);
        return Err(refuse());
    };
    state.attempts.succeeded(&presented.id);
    Ok(user)
}

/// The name a session cookie belongs to, with the forgery check.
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
    Ok(session.user)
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
            .entry(key.to_string())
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
            .entry(key.to_string())
            .or_insert((0, Instant::now()));
        if entry.1.elapsed() >= WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Forget the failures for an identifier that has just succeeded.
    pub fn succeeded(&self, key: &str) {
        self.locked().remove(key);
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
            "theme=dark; ariadne_session=sid.secret; other=1",
        )]))
        .expect("a session");
        assert_eq!(read.id, "sid");
        assert_eq!(read.secret, Secret::new("secret"));

        assert!(cookie(&headers(&[("cookie", "theme=dark")])).is_none());
        assert!(cookie(&headers(&[("cookie", "ariadne_session=nodot")])).is_none());
    }

    /// A role that cannot write is refused with 403, which says the caller is
    /// known and not allowed. A 404 would hide that difference and a 401 would ask
    /// them to log in again.
    #[test]
    fn a_viewer_cannot_change_anything() {
        let viewer = Caller {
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
        operator.may_manage_users().expect_err("and not who exists");

        let admin = Caller {
            role: Role::Admin,
            ..viewer
        };
        admin.may_write().unwrap();
        admin.may_manage_users().unwrap();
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
