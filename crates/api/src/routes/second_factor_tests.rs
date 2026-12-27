//! What each use of a password answers where the second factor of the account is on, which this build cannot
//! check: the answer and the count of a wrong password, and nothing written.

use std::sync::Arc;

use axum::http::Request;
use tadoru_core::totp::{TotpSeed, TotpStep};

use super::*;

const WRONG: &str = "not the passphrase";
const REASON: &str = "a second factor is on, and this build cannot check it";

/// A route that takes the password of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Login,
    Token,
    NewPassword,
}

const USES: [Use; 3] = [Use::Login, Use::Token, Use::NewPassword];

impl Use {
    /// A request with this password, of a session that starts here where the route needs one.
    fn asks(self, state: &crate::ApiState, password: &str) -> Request<Body> {
        match self {
            Self::Login => {
                let body = serde_json::json!({"user": "tester", "password": password}).to_string();
                with_body(Request::builder(), "POST", "/api/session", &body)
            }
            Self::Token => mint(person(&state.auth), password),
            Self::NewPassword => own_password(state, person(&state.auth), password),
        }
    }
}

/// Give the tester a second factor, whose seal no key of the server opens.
fn factor(state: &crate::ApiState, confirmed: bool) {
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    let id = state::FactorId::new([7; 16]);
    let sealing = state::SealingKey::of_durable(Arc::new(state::SealKey::generate().unwrap()));
    let factor = state::SecondFactor {
        id,
        sealed: sealing
            .seal(&TotpSeed::new([9; TotpSeed::LEN]), &tester, &id)
            .unwrap(),
        confirmed_at: confirmed.then_some(UnixSeconds::new(100)),
        last_step: TotpStep::new(0),
        created_at: UnixSeconds::new(100),
    };
    state::auth::testing::put_second_factor(&state.auth, &tester, &factor).unwrap();
}

/// All that a use of the password can write.
fn written(state: &crate::ApiState) -> (Option<String>, usize, usize, usize) {
    (
        state
            .auth
            .account_named("tester")
            .unwrap()
            .unwrap()
            .verifier,
        state.auth.tokens().unwrap().len(),
        state.auth.session_acts(100).unwrap().len(),
        state.auth.account_changes(100).unwrap().len(),
    )
}

/// `count` failed logins at the tester, over every address.
fn failed_before(state: &crate::ApiState, count: u32) {
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    for _ in 0..count {
        state.attempts.account_failed(Some((&tester.id, "tester")));
    }
}

/// `answer` is the one of a wrong password, and it counts as one: it was the ninth failure at its key and the
/// 100th at the account. The log says once why, with the name of the account.
async fn assert_wrong_password(
    (state, router): (&crate::ApiState, &axum::Router),
    kept: &crate::testing::Kept,
    asked: (Use, [Request<Body>; 2]),
    (wrong, answer): (&(StatusCode, String), (StatusCode, String)),
    before: &(Option<String>, usize, usize, usize),
) {
    let (uses, next) = asked;
    assert_eq!(&answer, wrong, "{uses:?}");
    let log = kept.text();
    let line = |text: &str| log.lines().filter(|line| line.contains(text)).count();
    assert_eq!(line("a password was refused"), 1, "{uses:?}: {log}");
    assert!(log.contains(REASON) && log.contains("tester"), "{log}");
    assert_eq!(
        line("reached the threshold of an hour"),
        1,
        "{uses:?}: {log}"
    );
    assert!(!log.contains(PASSWORD), "{log}");
    assert_eq!(&written(state), before, "{uses:?}: something was written");
    let [tenth, past] = next;
    // The account is past its count, which makes a login from an address wait. The socket never waits for it, so
    // the next two tries show the count of the key alone.
    let past_the_hour = [("tester".to_owned(), 100)];
    assert_eq!(state.attempts.accounts_past(), past_the_hour, "{uses:?}");
    let (status, _) = call(router, tenth).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{uses:?}");
    let (status, answer) = call(router, past).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{uses:?}: {answer}");
}

/// A right password where a second factor is on gets the answer of a wrong one, before and after the count of
/// it, writes nothing, and never asks for the write: another connection holds the lock of the state file, so a
/// write would wait and fail. Breaks, each alone: the refusal out of one of the three routes; no count for it.
#[tokio::test]
async fn a_right_password_where_a_factor_is_on_answers_as_a_wrong_one() {
    for uses in USES {
        let (dir, state, router) = door();
        let mut wrong = None;
        for _ in 0..8 {
            wrong = Some(call(&router, uses.asks(&state, WRONG)).await);
        }
        let wrong = wrong.unwrap();
        assert_eq!(wrong.0, StatusCode::UNAUTHORIZED, "{uses:?}");
        failed_before(&state, 91);
        let request = uses.asks(&state, PASSWORD);
        let next = [(); 2].map(|()| uses.asks(&state, WRONG));
        factor(&state, true);
        let before = written(&state);

        let (kept, _logging) = crate::testing::capture();
        let held = state::auth::testing::hold_writes(&dir.path().join("state")).unwrap();
        let answer = call(&router, request).await;
        drop(held);
        assert_wrong_password(
            (&state, &router),
            &kept,
            (uses, next),
            (&wrong, answer),
            &before,
        )
        .await;
    }
}

/// The factor comes on while the right password waits for its hash. The write finds it, so there is no session,
/// no token and no new password, and the answer, the count and the reason in the log are those of a factor that
/// was on before. Breaks, each alone: the condition out of the write of a session; out of the check that the
/// other two share; the answer of an account that changed for one of the three routes; a login that settles its
/// try before its session is there.
#[tokio::test]
async fn a_factor_that_comes_on_during_the_hash_answers_as_a_wrong_password() {
    for uses in USES {
        let (_dir, state, router) = door();
        let mut wrong = None;
        // The probe of the wait is one more.
        for _ in 0..7 {
            wrong = Some(call(&router, uses.asks(&state, WRONG)).await);
        }
        let wrong = wrong.unwrap();
        failed_before(&state, 91);
        let request = uses.asks(&state, PASSWORD);
        let probe = uses.asks(&state, WRONG);
        let next = [(); 2].map(|()| uses.asks(&state, WRONG));
        let before = written(&state);
        let (kept, _logging) = crate::testing::capture();
        let answer = during(
            &state,
            &router,
            probe,
            || request,
            || async {
                assert!(!kept.text().contains(REASON), "{uses:?}: not in the race");
                factor(&state, true);
            },
        )
        .await;
        assert_wrong_password(
            (&state, &router),
            &kept,
            (uses, next),
            (&wrong, answer),
            &before,
        )
        .await;
    }
}

/// A seed that waits for its first code is no factor, so each use of the password works. Break: ask for a row and
/// not for one that is confirmed.
#[tokio::test]
async fn a_seed_that_waits_refuses_no_password() {
    for uses in USES {
        let (_dir, state, router) = door();
        factor(&state, false);
        let (status, answer) = call(&router, uses.asks(&state, PASSWORD)).await;
        assert_eq!(status, StatusCode::OK, "{uses:?}: {answer}");
    }
}

/// Where the store does not say whether a factor is on, it counts as on: the answer of a wrong password, nothing
/// written, and the error in the log. Break: take the error for no factor.
#[tokio::test]
async fn a_factor_that_does_not_read_counts_as_on() {
    for uses in USES {
        let (dir, state, router) = door();
        let wrong = call(&router, uses.asks(&state, WRONG)).await;
        let request = uses.asks(&state, PASSWORD);
        let before = written(&state);
        state::auth::testing::break_table(&dir.path().join("state"), "second_factors").unwrap();
        let (kept, _logging) = crate::testing::capture();
        assert_eq!(call(&router, request).await, wrong, "{uses:?}");
        let log = kept.text();
        assert!(log.contains("counts as on"), "{uses:?}: {log}");
        assert!(log.contains(REASON), "{uses:?}: {log}");
        assert_eq!(written(&state), before, "{uses:?}");
    }
}

/// A session and an API token of before the factor still work, because no request asks for it. Break: ask for the
/// factor at each request.
#[tokio::test]
async fn a_session_and_a_token_of_before_the_factor_still_work() {
    let (_dir, state, router) = door();
    let session = person(&state.auth);
    factor(&state, true);
    for builder in [session, signed()] {
        let request = builder.uri("/api/accounts").body(Body::empty()).unwrap();
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

/// Over the network, a login after the full count of an hour waits, and neither its answer nor the one before it
/// tells whether a factor is on. The 100th failure is a wrong password with no factor, and the right one with a
/// factor. The status, the headers and the body are equal at each step. Breaks, each alone: no count of the
/// account for a login that a factor refused; that refusal before the count is asked.
#[tokio::test]
async fn a_login_past_the_count_over_the_network_tells_nothing_of_a_factor() {
    let mut answers = Vec::new();
    for on in [false, true] {
        let (_dir, state, _) = door();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        if on {
            factor(&state, true);
        }
        failed_before(&state, 99);
        assert!(state.attempts.accounts_past().is_empty());
        let mut seen = Vec::new();
        for password in [if on { PASSWORD } else { WRONG }, PASSWORD, WRONG] {
            let request = Use::Login.asks(&state, password);
            let (head, body) = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap()
                .into_parts();
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            seen.push((head.status, head.headers, body));
            // A login that waits is no failure of the account.
            let past_the_hour = [("tester".to_owned(), 100)];
            assert_eq!(state.attempts.accounts_past(), past_the_hour, "{on}");
        }
        let statuses: Vec<_> = seen.iter().map(|(status, ..)| *status).collect();
        let waits = StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(statuses, [StatusCode::UNAUTHORIZED, waits, waits], "{on}");
        answers.push(seen);
    }
    assert_eq!(answers[0], answers[1]);
}
