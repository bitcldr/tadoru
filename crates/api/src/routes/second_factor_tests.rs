//! What each use of a password answers where the store does not say whether the second factor of the account is on,
//! or where one comes on just before the write: the answer and the count of a wrong password, and nothing written.

use std::sync::Arc;

use axum::http::Request;
use tadoru_core::totp::{TotpSeed, TotpStep};

use super::*;
use crate::routes::login::{factor_unread, factor_unread_again, hooks};

const WRONG: &str = "not the passphrase";
const REASON: &str =
    "whether a second factor is on could not be read, or one came on during the request";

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
fn factor(store: &state::AuthStore, confirmed: bool) {
    let key = Arc::new(state::SealKey::generate().unwrap());
    factor_under(store, key, confirmed);
}

/// Give the tester a second factor that opens under `key`. Its seed is nine in each octet.
pub(super) fn factor_under(store: &state::AuthStore, key: Arc<state::SealKey>, confirmed: bool) {
    let tester = store.account_named("tester").unwrap().unwrap().id;
    factor_of(store, &tester, key, confirmed);
}

/// The same for `account`. Its sessions stay.
pub(super) fn factor_of(
    store: &state::AuthStore,
    account: &str,
    key: Arc<state::SealKey>,
    confirmed: bool,
) {
    let id = state::FactorId::new([7; 16]);
    let sealing = state::SealingKey::of_durable(key);
    let factor = state::SecondFactor {
        id,
        sealed: sealing
            .seal(&TotpSeed::new([9; TotpSeed::LEN]), account, &id)
            .unwrap(),
        confirmed_at: confirmed.then_some(UnixSeconds::new(100)),
        last_step: TotpStep::new(0),
        created_at: UnixSeconds::new(100),
    };
    state::auth::testing::put_second_factor(store, account, &factor).unwrap();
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

/// A right password where the store does not say whether a second factor is on gets the answer of a wrong one,
/// before and after the count of it, writes nothing, and never asks for the write: another connection holds the
/// lock of the state file, so a write would wait and fail. Breaks, each alone: the refusal out of one of the three
/// routes; no count for it.
#[tokio::test]
async fn a_right_password_where_a_factor_does_not_read_answers_as_a_wrong_one() {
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
        let before = written(&state);
        state::auth::testing::break_table(&dir.path().join("state"), "second_factors").unwrap();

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

/// What happens to the factor of an account that had none at the first ask.
#[derive(Debug, Clone, Copy)]
enum Late {
    /// It comes on.
    On,
    /// The store does not say any more whether one is on.
    Unread,
}

impl Late {
    fn happens(self, store: &state::AuthStore, root: &std::path::Path) {
        match self {
            Self::On => factor(store, true),
            Self::Unread => state::auth::testing::break_table(root, "second_factors").unwrap(),
        }
    }
}

/// The id of the tester, which is random for each state root.
fn tester(state: &crate::ApiState) -> String {
    state.auth.account_named("tester").unwrap().unwrap().id
}

/// The store fails while the right password waits for its hash. The second ask finds it, so there is no second
/// hash and no write: another connection holds the lock of the state file, so a write would wait and fail. The
/// answer, the count and the reason in the log are those of a store that failed before. Breaks, each alone: the
/// second ask out of one of the three routes; that ask after the hash of a new password; an error of it that
/// counts as no factor.
#[tokio::test]
async fn a_store_that_fails_during_the_hash_answers_as_a_wrong_password() {
    for (uses, late) in USES.map(|uses| (uses, Late::Unread)) {
        let (dir, state, router) = door();
        let root = dir.path().join("state");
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
        let held = std::cell::RefCell::new(None);
        let answer = during(
            &state,
            &router,
            probe,
            || request,
            || async {
                assert!(!kept.text().contains(REASON), "{uses:?}: not in the race");
                late.happens(&state.auth, &root);
                *held.borrow_mut() = Some(state::auth::testing::hold_writes(&root).unwrap());
            },
        )
        .await;
        drop(held);
        let hashed = hooks::new_passwords_hashed(&tester(&state));
        assert_eq!(hashed, 0, "{uses:?}, {late:?}: a second hash");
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

/// A wrong password gets the second ask for the factor too, on each route, so the ask itself tells nothing by its
/// time. Break: ask again only where the password was right, in one of the three routes.
#[tokio::test]
async fn a_wrong_password_gets_the_second_ask_too() {
    for uses in USES {
        let (_dir, state, router) = door();
        for password in [WRONG, PASSWORD] {
            let request = uses.asks(&state, password);
            let (asked, asks) = std::sync::mpsc::channel();
            hooks::after_the_second_ask(&tester(&state), move |_| asked.send(()).unwrap());
            let (status, answer) = call(&router, request).await;
            let right = password == PASSWORD;
            assert_eq!(status == StatusCode::OK, right, "{uses:?}: {answer}");
            assert_eq!(asks.try_recv(), Ok(()), "{uses:?}, right: {right}");
        }
    }
}

/// The factor comes on after the judge of the code, or the store fails then. The write finds it, so there is no
/// session, no token and no new password, and the answer, the count and the reason in the log are again those of a
/// wrong password. Breaks, each alone: the condition out of the write of a session; out of the check that the
/// other two share; an error of it that is an error of the write; the answer of an account that changed for one of
/// the routes; a login that settles its try before its session is there.
#[tokio::test]
async fn a_factor_that_comes_on_after_the_judge_answers_as_a_wrong_password() {
    for (uses, late) in USES
        .into_iter()
        .flat_map(|uses| [(uses, Late::On), (uses, Late::Unread)])
    {
        let (dir, state, router) = door();
        let root = dir.path().join("state");
        let mut wrong = None;
        for _ in 0..8 {
            wrong = Some(call(&router, uses.asks(&state, WRONG)).await);
        }
        let wrong = wrong.unwrap();
        failed_before(&state, 91);
        let request = uses.asks(&state, PASSWORD);
        let next = [(); 2].map(|()| uses.asks(&state, WRONG));
        let before = written(&state);
        let (kept, _logging) = crate::testing::capture();
        let (happened, happens) = std::sync::mpsc::channel();
        hooks::after_the_judge(&tester(&state), move |store| {
            late.happens(store, &root);
            happened.send(()).unwrap();
        });
        let answer = call(&router, request).await;
        happens.try_recv().expect("the judge did not come");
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
        factor(&state.auth, false);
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
        // The write refuses with the same answer, so the two asks before it are held to the rule apart from it.
        let tester = tester(&state);
        assert!(factor_unread(&state.auth, &tester), "{uses:?}");
        assert!(factor_unread_again(&state.auth, &tester), "{uses:?}");
    }
}

/// A session and an API token of before the factor still work, because no request asks for it. Break: ask for the
/// factor at each request.
#[tokio::test]
async fn a_session_and_a_token_of_before_the_factor_still_work() {
    let (_dir, state, router) = door();
    let session = person(&state.auth);
    factor(&state.auth, true);
    for builder in [session, signed()] {
        let request = builder.uri("/api/accounts").body(Body::empty()).unwrap();
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

/// Over the network, a login after the full count of an hour waits, and neither its answer nor the one before it
/// tells that a right password came while the factor does not read. The 100th failure is a wrong password with no
/// fault, and the right one with it. The status, the headers and the body are equal at each step. Breaks, each
/// alone: no count of the account for a login that an unread factor refused; that refusal before the count is
/// asked.
#[tokio::test]
async fn a_login_past_the_count_over_the_network_tells_nothing_of_an_unread_factor() {
    let mut answers = Vec::new();
    for unread in [false, true] {
        let (dir, state, _) = door();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        if unread {
            state::auth::testing::break_table(&dir.path().join("state"), "second_factors").unwrap();
        }
        failed_before(&state, 99);
        assert!(state.attempts.accounts_past().is_empty());
        let mut seen = Vec::new();
        for password in [if unread { PASSWORD } else { WRONG }, PASSWORD, WRONG] {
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
            assert_eq!(state.attempts.accounts_past(), past_the_hour, "{unread}");
        }
        let statuses: Vec<_> = seen.iter().map(|(status, ..)| *status).collect();
        let waits = StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(
            statuses,
            [StatusCode::UNAUTHORIZED, waits, waits],
            "{unread}"
        );
        answers.push(seen);
    }
    assert_eq!(answers[0], answers[1]);
}
