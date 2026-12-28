#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::{Role, UnixSeconds};
use tower::ServiceExt as _;

use crate::routes::tests::{call, get, patch, served, signed};

/// The `seq` of each row of one page of the account history, newest first, with the status.
async fn seqs_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
    let (status, body) = call(router, get(&format!("/api/accounts/history{query}"))).await;
    if status != StatusCode::OK {
        return (status, Vec::new());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    (
        status,
        rows.iter()
            .map(|row| row["seq"].as_u64().unwrap())
            .collect(),
    )
}

/// The pages of the account history cover each change once by `seq`, and a change written
/// between two reads moves no row of the next page.
#[tokio::test]
async fn the_pages_cover_the_account_history_once() {
    let (_dir, state, _, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let account = auth.accounts().unwrap().remove(0);
    let actor = tadoru_core::Acting::cli("test", "test");
    let token = |id: String| state::Token {
        id,
        verifier: String::from("hashed"),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    let (_, first) = seqs_of(&router, "?limit=1000").await;
    for n in first.len()..250 {
        auth.put_token(&token(format!("t{n}")), &actor, UnixSeconds::new(100))
            .unwrap();
    }

    let (status, page) = seqs_of(&router, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.len(), 200, "the default is 200 rows");
    let mut seen = Vec::new();
    let mut before = None;
    let mut lengths = Vec::new();
    for _ in 0..10 {
        let query = before.map_or("?limit=100".to_owned(), |before: u64| {
            format!("?limit=100&before={before}")
        });
        let (status, page) = seqs_of(&router, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        if page.is_empty() {
            break;
        }
        lengths.push(page.len());
        before = page.last().copied();
        seen.extend(page);
    }
    assert_eq!(lengths, [100, 100, 50]);
    let newest = seen[0];
    assert_eq!(seen, (1..=newest).rev().collect::<Vec<u64>>());

    let (_, top) = seqs_of(&router, "?limit=100").await;
    auth.put_token(&token("late".to_owned()), &actor, UnixSeconds::new(100))
        .unwrap();
    let next = format!("?limit=100&before={}", top.last().unwrap());
    let (_, next) = seqs_of(&router, &next).await;
    assert_eq!(
        next,
        (newest - 199..=newest - 100).rev().collect::<Vec<u64>>()
    );
    let (_, latest) = seqs_of(&router, "?limit=1").await;
    assert_eq!(
        latest,
        [newest + 1],
        "control: the new row is on the first page"
    );
}

/// A page of the account history that does not read is a problem document. Control: the
/// bounds themselves read.
#[tokio::test]
async fn a_bad_page_of_the_account_history_is_a_problem() {
    let (_dir, router, _) = served();
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?before=x",
        "?before=-1",
        "?limit=1&limit=2",
    ] {
        let response = router
            .clone()
            .oneshot(get(&format!("/api/accounts/history{query}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(kind, "application/problem+json", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{query}");
    }
    for query in ["?limit=1", "?limit=1000"] {
        let (status, _) = seqs_of(&router, query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
    }
    let (status, none) = seqs_of(&router, "?before=0").await;
    assert_eq!((status, none), (StatusCode::OK, Vec::new()));
    let (_, all) = seqs_of(&router, "").await;
    assert!(!all.is_empty());
    let past = format!("?before={}", all[0] + 1);
    for query in ["?before=18446744073709551615", past.as_str()] {
        let (status, page) = seqs_of(&router, query).await;
        assert_eq!((status, &page), (StatusCode::OK, &all), "{query}");
    }
}

/// An operator changes settings and not who exists. That is the whole
/// difference between the two roles.
#[tokio::test]
async fn an_operator_cannot_change_who_exists() {
    let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (setting, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(setting, StatusCode::OK, "{body}");

    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"viewer"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // And reading who exists is an administrator's business too: a role is a
    // fact about somebody else.
    assert_eq!(
        call(&router, get("/api/accounts")).await.0,
        StatusCode::FORBIDDEN
    );
    // The setting change was a revision. The refused account change was not one
    // at all, because an account is not configuration.
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// An administrator adds somebody. The new account has no password, and adding
/// it is not a configuration change.
#[tokio::test]
async fn an_administrator_adds_somebody() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"bob","role":"viewer","display":"Bob"}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let made: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(made["role"], "viewer");
    assert_eq!(made["can_log_in"], false);
    assert!(!made["id"].as_str().unwrap().is_empty());

    let (_, read) = call(&router, get("/api/accounts")).await;
    let accounts: serde_json::Value = serde_json::from_str(&read).unwrap();
    let bob = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "bob")
        .expect("bob is listed");
    assert_eq!(bob["display"], "Bob");
    // Nothing a read answers with proves an identity.
    for word in ["password", "argon2", "verifier"] {
        assert!(!read.contains(word), "{word} is in the answer: {read}");
    }

    // And no revision, because an account is not configuration.
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );

    // The change is in the accounts' own history instead.
    let (_, history) = call(&router, get("/api/accounts/history")).await;
    assert!(history.contains("\"action\":\"create\""), "{history}");
    assert!(history.contains("\"name\":\"bob\""), "{history}");
}

/// A role the server does not know is refused, so a typo cannot decide what
/// somebody may do.
#[tokio::test]
async fn a_role_that_does_not_exist_is_refused() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"superuser"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("superuser"), "{body}");
    assert!(
        body.contains("admin"),
        "the refusal lists the roles: {body}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// The last administrator who can log in cannot be demoted or removed, because
/// the way back is a setup token rather than a file to edit.
#[tokio::test]
async fn the_last_administrator_cannot_be_demoted() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    // By identifier: a request names an account by the thing a rename does not move.
    let demote = |name: &str| {
        let id = auth
            .account_named(name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name} has an account"))
            .id;
        signed()
            .method("PATCH")
            .uri(format!("/api/accounts/{id}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"role":"viewer"}"#))
            .unwrap()
    };

    // The harness makes two administrators who can log in, so one can step down. The answer is the account
    // after the change and no more.
    let (status, body) = call(&router, demote("keeper")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let keeper = auth.account_named("keeper").unwrap().unwrap();
    assert_eq!(
        body,
        format!(
            r#"{{"id":"{}","name":"keeper","role":"viewer","can_log_in":true,"created_at":{},"updated_at":{}}}"#,
            keeper.id,
            keeper.created_at.value(),
            keeper.updated_at.value()
        )
    );

    // The last one cannot.
    let (status, body) = call(&router, demote("tester")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("last administrator"), "{body}");
    assert_eq!(
        auth.account_named("tester").unwrap().unwrap().role,
        Role::Admin,
        "the role changed anyway"
    );

    // And neither can they be removed.
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!(
                "/api/accounts/{}",
                auth.account_named("tester").unwrap().unwrap().id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(auth.account_named("tester").unwrap().is_some());
}

/// The API cannot leave a server with nobody who can administer, and it writes a
/// setup token if something else does.
///
/// The guard is in the store, inside the transaction that would do it, so two
/// requests cannot each see the other administrator and both act. The check after
/// a change is the second line: an account change is now the way a server loses
/// its last administrator, so the way back in is written there rather than at the
/// next restart. Both found by review.
#[tokio::test]
async fn the_api_cannot_leave_nobody_who_can_administer() {
    let (dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let token = crate::setup::path(&dir.path().join("state"));
    assert!(!token.exists(), "a served harness needs no token");

    let demote = |name: &str| {
        let id = auth
            .account_named(name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name} has an account"))
            .id;
        signed()
            .method("PATCH")
            .uri(format!("/api/accounts/{id}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"role":"viewer"}"#))
            .unwrap()
    };

    // One of two steps down.
    let (status, body) = call(&router, demote("keeper")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!token.exists(), "somebody can still administer");

    // The last one cannot, over the API or by removal.
    let (status, body) = call(&router, demote("tester")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!(
                "/api/accounts/{}",
                auth.account_named("tester").unwrap().unwrap().id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        auth.account_named("tester").unwrap().unwrap().role,
        Role::Admin
    );

    // And the state root has no token, because nothing was lost.
    assert!(!token.exists());
}

/// Somebody removed from `users.toml` loses their password and their tokens, so
/// the same name added again later does not come back with the old password
/// Removing an account takes away what proved it, in one transaction: the
/// verifier, the tokens and the sessions.
///
/// This used to be a rule that a pass applied after every configuration change,
/// because the identity was in a file and the credential was in a database. A
/// failure between the two left a credential that came back to life when the
/// name was reused. There is nothing to chase now.
#[tokio::test]
async fn removing_an_account_takes_away_what_proved_it() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // A second account with a password and a token of their own.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let bob = auth.account_named("bob").unwrap().expect("bob");
    auth.set_password(
        &bob.id,
        "verifier",
        None,
        state::Vouch::Host,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();

    let (presented, whole) = tadoru_core::Presented::generate();
    auth.put_token(
        &state::Token {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(bob.id.clone()),
            created_at: UnixSeconds::new(100),
            expires_at: None,
            spent_at: None,
        },
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
    let as_bob = || {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {}", whole.expose()))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&router, as_bob()).await.0, StatusCode::OK);

    // Now bob goes.
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!("/api/accounts/{}", bob.id))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
    assert!(auth.account_named("bob").unwrap().is_none());
    assert!(
        auth.token(&presented.id).unwrap().is_none(),
        "the token outlived the account"
    );

    // A name that comes back is a different account, so nothing of bob's works
    // for it. That is what the identifier is for.
    let (status, _) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let again = auth.account_named("bob").unwrap().expect("bob again");
    assert_ne!(again.id, bob.id);
    assert!(!again.can_log_in(), "the old password came back");
    assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
}

/// A name another account has is the caller's mistake, so it is a conflict.
#[tokio::test]
async fn a_name_another_account_has_is_a_conflict_and_not_a_failure() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state, crate::Door::Socket);

    let add = || {
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap()
    };
    assert_eq!(call(&router, add()).await.0, StatusCode::CREATED);

    // 409 and not 500. A name collision reported as a server failure sends an
    // operator looking for a broken database. Found by review.
    let (status, body) = call(&router, add()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("that name"), "{body}");
}

/// An account an administrator added can be given a password and then log in.
/// Changing your own needs the one being replaced.
#[tokio::test]
async fn a_password_makes_an_account_usable() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let accounts = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let add = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
        .unwrap();
    assert_eq!(call(&router, add).await.0, StatusCode::CREATED);

    // An administrator sets it with the own password, without a current one, which there is not.
    let set = |user: &str, body: serde_json::Value| {
        let who = accounts
            .account_named(user)
            .unwrap()
            .map_or_else(|| String::from("no-such-account"), |account| account.id);
        super::super::tests::person(&accounts)
            .method("PUT")
            .uri(format!("/api/accounts/{who}/password"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (status, body) = call(
        &router,
        set(
            "bob",
            serde_json::json!({"password": "bob's long passphrase", "proof": {"password": "a long enough passphrase"}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, r#"{"tokens_ended":0}"#);

    // And bob can log in with it.
    let login = |password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "bob", "password": password}).to_string(),
            ))
            .unwrap()
    };
    assert_eq!(
        call(&router, login("bob's long passphrase")).await.0,
        StatusCode::OK
    );

    // Nobody without an account gets one.
    let (status, body) = call(
        &router,
        set(
            "nobody",
            serde_json::json!({"password": "a long enough passphrase"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // And a password too short to be one is refused.
    let (status, body) = call(
        &router,
        set("bob", serde_json::json!({"password": "short"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

/// Changing your own password needs the one being replaced, so a borrowed
/// session cannot lock its owner out of their own account.
#[tokio::test]
async fn changing_your_own_password_needs_the_current_one() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    auth.set_password(
        &tester.id,
        &tadoru_core::hash_password(&tadoru_core::Secret::new("the first passphrase")).unwrap(),
        None,
        state::Vouch::Host,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
    the_test_token_again(&auth, &tester.id);
    let router = crate::testing::router(state, crate::Door::Socket);

    let tester = auth.account_named("tester").unwrap().expect("the tester");
    let change = |body: serde_json::Value| {
        signed()
            .method("PUT")
            .uri(format!("/api/accounts/{}/password", tester.id))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    let (status, body) = call(
        &router,
        change(serde_json::json!({"password": "the second passphrase"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = call(
        &router,
        change(serde_json::json!({
            "password": "the second passphrase",
            "current": "not the first passphrase",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = call(
        &router,
        change(serde_json::json!({
            "password": "the second passphrase",
            "current": "the first passphrase",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body, r#"{"tokens_ended":1}"#,
        "the token that made the change is not counted"
    );
}

/// Put the test token of `tester` back, after a password set through the store ended it with the
/// other API tokens of the account.
fn the_test_token_again(auth: &state::AuthStore, tester: &str) {
    let presented = tadoru_core::Presented::parse(crate::testing::TOKEN).expect("a token");
    let token = state::Token {
        id: presented.id,
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(tester.to_string()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    auth.put_token(
        &token,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
}
