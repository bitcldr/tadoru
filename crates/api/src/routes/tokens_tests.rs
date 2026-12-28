#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::routes::*;
use axum::body::Body;
use axum::http::Request;

use crate::routes::tests::{call, get, person, signed};

/// A token is shown once, works, and stops working when it is revoked.
#[tokio::test]
async fn a_token_is_shown_once_and_revoked_by_deletion() {
    let (_dir, state, router) = door();

    let request = person(&state.auth)
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"label":"a script","proof":{"password":"a long enough passphrase"}}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = created["token"].as_str().expect("the token").to_string();
    let id = created["id"].as_str().expect("the identifier").to_string();

    // It works.
    let with_new = || {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&router, with_new()).await.0, StatusCode::OK);

    // The list carries the label and never the token.
    let (_, listed) = call(&router, get("/api/tokens")).await;
    assert!(listed.contains("a script"), "{listed}");
    assert!(
        !listed.contains(&token),
        "the list carried the token itself"
    );

    // And revoking it stops it at once.
    let request = signed()
        .method("DELETE")
        .uri(format!("/api/tokens/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, request).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&router, with_new()).await.0, StatusCode::UNAUTHORIZED);
}

/// The requests of a token and of a session write nothing: the time waits in memory, and one write
/// takes it. A wrong secret leaves no time.
#[tokio::test]
async fn a_thousand_requests_of_a_token_wait_for_one_write() {
    let (_dir, state, router) = door();
    let (id, _) = crate::testing::TOKEN.split_once('.').unwrap();
    let used = state::AccountCredential::Token(id.to_owned());

    let wrong = Request::builder()
        .uri("/api/server")
        .header("authorization", format!("Bearer {id}.not-the-secret"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, wrong).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(state.auth.unwritten_use(&used), None);

    for _ in 0..1_000 {
        assert_eq!(call(&router, get("/api/server")).await.0, StatusCode::OK);
    }
    assert!(state.auth.unwritten_use(&used).is_some());
    assert_eq!(state.auth.write_last_uses().unwrap(), 1);
    assert_eq!(state.auth.unwritten_use(&used), None);

    let request = person(&state.auth)
        .uri("/api/server")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, request).await.0, StatusCode::OK);
    assert_eq!(state.auth.write_last_uses().unwrap(), 1);
}

/// The password of every account of the test server.
const PASSWORD: &str = "a long enough passphrase";

/// A served socket door, its state and the router.
fn door() -> (tempfile::TempDir, crate::ApiState, axum::Router) {
    let (dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    (dir, state, router)
}

/// `POST /api/tokens` with this body, from a new session of the tester.
fn mint(state: &crate::ApiState, body: Option<serde_json::Value>) -> Request<Body> {
    let builder = person(&state.auth).method("POST").uri("/api/tokens");
    match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

/// The API tokens in the store.
fn api_tokens(state: &crate::ApiState) -> usize {
    state
        .auth
        .tokens()
        .unwrap()
        .into_iter()
        .filter(|token| token.kind == state::TokenKind::Api)
        .count()
}

/// A mint with no body, or with a body with no proof, is 403 with `setting`, so a form shows its field, and makes
/// no token. A `password` beside no proof is a field that the body does not have, and is 422. The same body with the proof makes one. Break: let a mint with
/// no proof through.
#[tokio::test]
async fn a_mint_with_no_proof_is_403() {
    let (_dir, state, router) = door();
    let before = api_tokens(&state);
    for body in [None, Some(serde_json::json!({"label": "a script"}))] {
        let (status, answer) = call(&router, mint(&state, body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert!(answer.contains("proof-needed"), "{answer}");
        assert_eq!(setting_of(&answer), Some(String::from("proof")), "{answer}");
    }
    let old = serde_json::json!({"password": PASSWORD});
    let (status, answer) = call(&router, mint(&state, Some(old))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("unreadable-body"), "{answer}");
    assert_eq!(api_tokens(&state), before, "a token was made with no proof");

    let right = serde_json::json!({"label": "a script", "proof": {"password": PASSWORD}});
    let (status, answer) = call(&router, mint(&state, Some(right))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(api_tokens(&state), before + 1);
}

/// The days of the own token give its end, in the answer and in the row. Break: leave the days out of the
/// row of the own token.
#[tokio::test]
async fn the_own_token_ends_after_the_days_that_were_asked() {
    let (_dir, state, router) = door();
    let body = serde_json::json!({"proof": {"password": PASSWORD}, "expires_in_days": 1});
    let before = crate::routes::now_seconds();
    let (status, answer) = call(&router, mint(&state, Some(body))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let made: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let ends = made["expires_at"].as_i64().unwrap();
    let day = 24 * 60 * 60;
    assert!(
        (before + day..=crate::routes::now_seconds() + day).contains(&ends),
        "{ends}"
    );
    let stored = state.auth.tokens().unwrap();
    let stored = stored
        .iter()
        .find(|token| made["id"] == token.id.as_str())
        .unwrap();
    assert_eq!(stored.expires_at, Some(tadoru_core::UnixSeconds::new(ends)));
}

/// A mint with a wrong password is 401, makes no token, and counts as a failed login: in the
/// count of the account over every address, and on the keys of a login, so the eleventh try is
/// 429 even with the right password. The control is the right password before any guess, which
/// counts nothing. Break: settle the attempt as a success on a wrong password, or leave out the
/// count of the account.
#[tokio::test]
async fn a_mint_with_a_wrong_password_is_401_and_counts_as_a_failed_login() {
    let (_dir, state, router) = door();
    let right = || {
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": PASSWORD}})),
        )
    };
    let wrong = || {
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": "not the passphrase"}})),
        )
    };

    assert_eq!(call(&router, right()).await.0, StatusCode::OK);
    assert_eq!(state.attempts.accounts_counted().0, 0);
    let before = api_tokens(&state);

    let (status, answer) = call(&router, wrong()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert!(
        answer.contains("not the password of your account"),
        "{answer}"
    );
    assert_eq!(setting_of(&answer), Some(String::from("proof")), "{answer}");
    assert_eq!(api_tokens(&state), before, "a wrong password made a token");
    assert_eq!(
        state.attempts.accounts_counted(),
        (1, false),
        "the guess is not in the count of the account"
    );

    for _ in 1..10 {
        assert_eq!(call(&router, wrong()).await.0, StatusCode::UNAUTHORIZED);
    }
    let (status, answer) = call(&router, right()).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "ten guesses at the password of a mint were not counted: {answer}"
    );
    assert_eq!(api_tokens(&state), before);
}

/// A token made before a new password is refused after it, and the answer of the change counts
/// it with the token that made the change. A token of another account stays. Break: keep the
/// tokens at a new password, or answer the change with no count.
#[tokio::test]
async fn a_token_made_before_a_new_password_is_refused_after_it() {
    let (_dir, state, router) = door();
    let (status, answer) = call(
        &router,
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": PASSWORD}})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let made: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let made = made["token"].as_str().unwrap().to_string();

    // A token of keeper, the other account, put the way a mint puts one.
    let keeper = state.auth.account_named("keeper").unwrap().unwrap();
    let (presented, other) = tadoru_core::Presented::generate();
    state
        .auth
        .put_token(
            &state::Token {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                kind: state::TokenKind::Api,
                label: None,
                account: Some(keeper.id.clone()),
                created_at: tadoru_core::UnixSeconds::new(100),
                expires_at: None,
                spent_at: None,
            },
            &tadoru_core::Acting::cli("test", "test"),
            tadoru_core::UnixSeconds::new(100),
        )
        .unwrap();

    let with = |token: &str| {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&router, with(&made)).await.0, StatusCode::OK);
    assert_eq!(call(&router, with(other.expose())).await.0, StatusCode::OK);

    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let change = signed()
        .method("PUT")
        .uri(format!("/api/accounts/{}/password", tester.id))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"password": "a new long passphrase", "current": PASSWORD})
                .to_string(),
        ))
        .unwrap();
    let (status, answer) = call(&router, change).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answered: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answered, serde_json::json!({"tokens_ended": 2}));

    assert_eq!(
        call(&router, with(&made)).await.0,
        StatusCode::UNAUTHORIZED,
        "a token outlived the new password"
    );
    assert_eq!(
        call(&router, with(crate::testing::TOKEN)).await.0,
        StatusCode::UNAUTHORIZED,
        "the token that made the change outlived it"
    );
    assert_eq!(
        call(&router, with(other.expose())).await.0,
        StatusCode::OK,
        "the token of another account ended"
    );
}

/// The `Debug` of a new token shows no password. Break: derive the `Debug` of the proof.
#[test]
fn the_debug_of_a_new_token_shows_no_password() {
    let asked = NewToken {
        label: Some(String::from("a script")),
        proof: serde_json::from_str(r#"{"password": "hunter2-password"}"#).unwrap(),
        expires_in_days: None,
    };
    let shown = format!("{asked:?}");
    assert!(
        shown.contains("Proof(..)") && shown.contains("a script"),
        "{shown}"
    );
    assert!(!shown.contains("hunter2"), "{shown}");
}

/// A good password on a mint clears the failures of the account, as a login does: nine wrong, the
/// right one, then nine wrong again, and each of the last nine is 401 and not 429. Break: give the
/// reservation back on a success in place of settling it as one.
#[tokio::test]
async fn a_good_mint_clears_the_failures_of_the_account() {
    let (_dir, state, router) = door();
    let right = || {
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": PASSWORD}})),
        )
    };
    let wrong = || {
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": "not the passphrase"}})),
        )
    };
    for _ in 0..9 {
        assert_eq!(call(&router, wrong()).await.0, StatusCode::UNAUTHORIZED);
    }
    let (status, answer) = call(&router, right()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for n in 0..9 {
        let (status, answer) = call(&router, wrong()).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "guess {n} after the success: {answer}"
        );
    }
}

/// A password changed while a mint waits for the hash: the mint checked the right password against
/// the old verifier, so it answers 401 "Your account changed", writes no token, and counts nothing.
/// The permits of the hash are held, so the mint waits after its reads, and the reads run on the
/// thread of the request, so the count of the reads says where it waits. Break: write the token
/// with `put_token`, or count the case as a failure.
#[tokio::test]
async fn a_password_changed_during_a_mint_makes_no_token() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let reads = || {
        state
            .auth_reads
            .started
            .load(std::sync::atomic::Ordering::SeqCst)
    };

    // How many reads a mint makes before it waits for the hash. The last one of a mint, the judge of a code, comes
    // after it.
    let before = reads();
    let (status, answer) = call(
        &router,
        mint(
            &state,
            Some(serde_json::json!({"proof": {"password": PASSWORD}})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let per_mint = reads() - before - 1;
    let made = api_tokens(&state);

    let all = u32::try_from(state.hashing.available_permits()).unwrap();
    let held = std::sync::Arc::clone(&state.hashing)
        .acquire_many_owned(all)
        .await
        .unwrap();
    let start = reads();
    let request = mint(
        &state,
        Some(serde_json::json!({"label": "late", "proof": {"password": PASSWORD}})),
    );
    let waiting = tokio::spawn({
        let router = router.clone();
        async move { call(&router, request).await }
    });
    assert!(
        crate::testing::within(std::time::Duration::from_secs(4), || reads()
            >= start + per_mint)
        .await,
        "the mint did not reach the hash"
    );

    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("a new long passphrase")).unwrap();
    let ended = state
        .auth
        .set_password(
            &tester.id,
            &verifier,
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            tadoru_core::UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(ended, state::Replaced::Applied { tokens_ended: made });
    drop(held);

    let (status, answer) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert!(answer.contains("Your account changed"), "{answer}");
    assert_eq!(setting_of(&answer), None, "{answer}");
    assert_eq!(api_tokens(&state), 0, "a token outlived the change");
    assert_eq!(
        state.attempts.accounts_counted(),
        (0, false),
        "a right password was counted as a guess"
    );
}

/// The member `setting` of a problem document, where it has one.
fn setting_of(answer: &str) -> Option<String> {
    let problem: serde_json::Value = serde_json::from_str(answer).unwrap();
    problem["setting"].as_str().map(str::to_owned)
}

/// Only the two refusals of the proof name it in `setting`. A label too long, a body that is not
/// JSON and a field of the wrong type name no field. Break: put `setting` on the problem of a body
/// that does not read, or on the refusal of the label.
#[tokio::test]
async fn the_other_refusals_of_a_mint_name_no_setting() {
    let (_dir, state, router) = door();
    let long = "x".repeat(201);
    let refusals = [
        (
            mint(
                &state,
                Some(serde_json::json!({"label": long, "proof": {"password": PASSWORD}})),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            mint(
                &state,
                Some(serde_json::json!({"label": 7, "proof": {"password": PASSWORD}})),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            mint(&state, Some(serde_json::json!({"proof": {}}))),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            person(&state.auth)
                .method("POST")
                .uri("/api/tokens")
                .header("content-type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (request, status) in refusals {
        let (answered, answer) = call(&router, request).await;
        assert_eq!(answered, status, "{answer}");
        assert_eq!(setting_of(&answer), None, "{answer}");
    }
}

/// The role `admin` that a login provider gave goes between the check of the route and the write. The token of the
/// other account stays, and the answer is the one of a person who never had the role. A token of the caller that goes
/// there is 401. Break: the write takes what the check found.
#[cfg(debug_assertions)]
#[test]
fn a_right_that_goes_before_the_write_revokes_no_token_of_another_account() {
    use state::auth::testing::{
        count_outside, put_outside_group, put_outside_identity, put_sign_in_state,
    };
    // One blocking thread, which the test holds. So the write waits, and the reads of the check run at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    type Step<'a> = &'a dyn Fn(&crate::ApiState, &str);
    let cases: [(Step<'_>, StatusCode, bool); 3] = [
        (&|_, _| {}, StatusCode::NO_CONTENT, false),
        (
            &|state, _| count_outside(&state.auth, false).unwrap(),
            StatusCode::FORBIDDEN,
            true,
        ),
        (
            &|state, account| {
                let by = tadoru_core::Acting::cli("test", "test");
                let at = tadoru_core::UnixSeconds::new(200);
                let verifier = "a-verifier";
                let host = state::Vouch::Host;
                let set = state
                    .auth
                    .set_password(account, verifier, None, host, &by, at);
                assert!(matches!(set, Ok(state::Replaced::Applied { .. })));
            },
            StatusCode::UNAUTHORIZED,
            true,
        ),
    ];
    for (between, wanted, stays) in cases {
        runtime.block_on(async {
            let (_dir, mut state, _manager, token) =
                crate::testing::served_as(tadoru_core::Role::Limited);
            state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
            let router = crate::testing::router(state.clone(), crate::Door::Socket);
            let host = tadoru_core::Acting::cli("root", "uid 0");
            let now = tadoru_core::UnixSeconds::new(crate::routes::now_seconds());
            let vouch = state::Vouch::Host;
            let role = tadoru_core::Role::Admin;
            let made = state
                .auth
                .create_account("root", role, None, None, vouch, &host, now);
            let root = made.unwrap().unwrap();
            let theirs = state::Token {
                id: String::from("theirs"),
                verifier: String::from("a-hash"),
                kind: state::TokenKind::Api,
                label: None,
                account: Some(root.id),
                created_at: now,
                expires_at: None,
                spent_at: None,
            };
            state.auth.put_token(&theirs, &host, now).unwrap();
            let made = state
                .auth
                .create_account_group("chiefs", role, vouch, &host, now);
            let state::GroupMade::Applied(group) = made.unwrap() else {
                panic!("the group is not there");
            };
            let tester = state.auth.account_named("tester").unwrap().unwrap().id;
            let issuer = "https://login.home.example";
            put_sign_in_state(&state.auth, Some(issuer), Some([7; 16]), 30).unwrap();
            put_outside_identity(&state.auth, "link", &tester, issuer, Some(now)).unwrap();
            put_outside_group(&state.auth, "link", &group.id).unwrap();
            count_outside(&state.auth, true).unwrap();

            let (let_go, held) = std::sync::mpsc::channel::<()>();
            let thread = tokio::task::spawn_blocking(move || held.recv());
            let request = Request::builder()
                .method("DELETE")
                .uri("/api/tokens/theirs")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let asked = tokio::spawn({
                let router = router.clone();
                async move { call(&router, request).await }
            });
            let reads = || {
                state
                    .auth_reads
                    .started
                    .load(std::sync::atomic::Ordering::SeqCst)
            };
            // The caller and the token that it names.
            let bound = std::time::Duration::from_secs(10);
            assert!(crate::testing::within(bound, || reads() >= 2).await);
            assert!(!asked.is_finished());
            between(&state, &tester);
            let_go.send(()).unwrap();
            let (status, answer) = asked.await.unwrap();
            assert_eq!(status, wanted, "{answer}");
            assert_eq!(state.auth.token("theirs").unwrap().is_some(), stays);
            thread.await.unwrap().unwrap();
        });
    }
}
