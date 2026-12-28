#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::path::PathBuf;

use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

#[cfg(debug_assertions)]
use crate::routes::tests::assert_log_holds_no_secret;
use crate::routes::tests::{answered, call, log_in_through, redeem_as};

/// The setup token creates the first administrator, once. The second attempt
/// fails, the identity is in `users.toml`, the verifier is not, and the file in
/// the state root is gone.
#[tokio::test]
async fn the_setup_token_works_once() {
    let (dir, state, manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let redeem = |token: String| {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token,
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&router, redeem(token.expose().to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let identity: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(identity["user"], "alice");
    assert_eq!(identity["role"], "admin");

    // Once. A spent token is gone rather than something to retry.
    let (again, body) = call(&router, redeem(token.expose().to_string())).await;
    assert_eq!(again, StatusCode::UNAUTHORIZED, "{body}");

    // The identity and the verifier are one row, and one transaction made both.
    // Nothing about the account is in the configuration.
    let account = auth.account_named("alice").unwrap().expect("the account");
    assert_eq!(account.role, Role::Admin);
    assert!(account.can_log_in());
    let revision = manager.generations().current().unwrap().unwrap();
    let files = manager.files_of(revision).unwrap();
    assert!(
        !files.contains_key(&PathBuf::from("users.toml")),
        "the configuration carries an account file"
    );

    // And the first account's own history says where it came from.
    let history = auth.account_changes(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].actor, state::AccountChange::SETUP);
    assert_eq!(history[0].name, "alice");

    // And the file in the state root goes with the token.
    assert!(
        !crate::setup::path(&dir.path().join("state")).exists(),
        "the setup token file stayed"
    );
}

/// Two requests carrying one valid token make one administrator, not two.
///
/// Both pass the token check, because that check is a read. The identity is
/// written under the write path's lock, and the second one finds the first
/// already there. Without that check the loser answered a refusal and left an
/// administrator in `users.toml` that nobody has a credential for. Found by
/// review.
#[tokio::test]
async fn two_requests_with_one_token_make_one_administrator() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // Both at once, which is the case the lock is for. Sequential requests are
    // refused by the spent token alone and prove nothing about the race.
    let alice = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { call(&router, redeem_as(&token, "alice")).await })
    };
    let bob = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { call(&router, redeem_as(&token, "bob")).await })
    };
    let (alice, bob) = (alice.await.unwrap(), bob.await.unwrap());

    // Exactly one of them wins, whichever got the lock first.
    let winners = [&alice, &bob]
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .count();
    assert_eq!(winners, 1, "alice: {alice:?}, bob: {bob:?}");

    // And only the winner has an account. The loser answered a refusal, and one
    // transaction is what makes that true rather than a lock alone.
    let made = ["alice", "bob"]
        .iter()
        .filter(|name| auth.account_named(name).unwrap().is_some())
        .count();
    assert_eq!(made, 1, "two accounts were made from one token");
}

/// An administrator who can already log in refuses a setup, even with a usable
/// token. Both halves are the condition: the role and a credential.
#[tokio::test]
async fn setup_is_refused_once_somebody_can_administer() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let store = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // An administrator who can log in: the role, and a verifier a password can
    // really be checked against. Text that is not one was enough while the store
    // asked whether a row existed, and it stands for the opposite now: a row
    // nobody can log in as is what a setup token mends. Found by review.
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase")).unwrap();
    store
        .create_account(
            "alice",
            Role::Admin,
            None,
            Some(&verifier),
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(1000),
        )
        .unwrap()
        .unwrap();

    let (status, body) = call(&router, redeem_as(&token, "bob")).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(
        store.account_named("bob").unwrap().is_none(),
        "bob was made anyway"
    );
}

/// And the recovery path still works: a name holding the role with no credential
/// is a server nobody can administer, which is exactly when a fresh token is
/// written. Refusing on the role alone made that token useless. Found by review,
/// and this test is what would have caught it.
#[tokio::test]
async fn setup_still_works_when_the_administrator_cannot_log_in() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let store = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // The role, and nothing that proves it. This is the demoted-administrator
    // state that `setup::ensure` writes a token for.
    let alice = store
        .create_account(
            "alice",
            Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(1000),
        )
        .unwrap()
        .unwrap();
    assert!(!alice.can_log_in());

    let (status, body) = call(&router, redeem_as(&token, "bob")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bob = store.account_named("bob").unwrap().expect("bob");
    assert_eq!(bob.role, Role::Admin);
    assert!(bob.can_log_in());
}

/// `GET /api/setup` on every door, through the real router: a usable token, a missing one,
/// and an administrator. It needs no credential, a wrong one changes nothing and counts no
/// failure, and the answer is not kept by a cache.
#[tokio::test]
async fn the_setup_state_is_open_on_every_door() {
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let (dir, state, _manager, token) = crate::testing::fresh();
        let attempts = std::sync::Arc::clone(&state.attempts);
        let router = crate::testing::router(state, door);
        let read = |credential: Option<(&str, String)>| {
            let mut request = Request::builder().uri("/api/setup");
            if let Some((name, value)) = credential {
                request = request.header(name, value);
            }
            request.body(Body::empty()).unwrap()
        };
        let answer = |request: Request<Body>| {
            let router = router.clone();
            async move {
                let answer = router.oneshot(request).await.unwrap();
                let cache = answer.headers().get(header::CACHE_CONTROL).cloned();
                let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20);
                let body = String::from_utf8(bytes.await.unwrap().to_vec()).unwrap();
                (body, cache)
            }
        };
        let usable = String::from(r#"{"needed":true,"token_usable":true}"#);
        let no_store = Some(axum::http::HeaderValue::from_static("no-store"));
        assert_eq!(answer(read(None)).await, (usable.clone(), no_store.clone()));
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let wrong = [
            ("authorization", bearer),
            (
                "cookie",
                format!("{}=gone.not-a-secret", crate::auth::cookie_name(door)),
            ),
        ];
        for credential in wrong {
            let (body, _) = answer(read(Some(credential.clone()))).await;
            assert_eq!(body, usable, "{door:?} {credential:?}");
        }
        assert_eq!(attempts.count_of_id("testtoken"), (0, 0), "{door:?}");
        assert_eq!(attempts.count("cred 192.0.2.9"), (0, 0), "{door:?}");

        // A missing token is not usable, and the answer names no path.
        let file = crate::setup::path(&dir.path().join("state"));
        let kept = std::fs::read(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let (body, _) = answer(read(None)).await;
        assert_eq!(body, r#"{"needed":true,"token_usable":false}"#, "{door:?}");
        // Back as the store writes it, at mode 0600, so the token is usable again.
        let mut restore = std::fs::OpenOptions::new();
        restore.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut restore, crate::setup::FILE_MODE);
        std::io::Write::write_all(&mut restore.open(&file).unwrap(), &kept).unwrap();
        let (body, _) = answer(read(None)).await;
        assert_eq!(body, usable, "{door:?}");

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {body}");
        let (body, cache) = answer(read(None)).await;
        assert_eq!((body.as_str(), cache), (r#"{"needed":false}"#, no_store));
    }
}

/// `token_usable` is the question of the next start, not of a redemption. A token whose file
/// somebody widened is one the next start replaces, and until then it still redeems.
#[cfg(unix)]
#[tokio::test]
async fn a_widened_token_is_not_usable_and_still_redeems() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let root = dir.path().join("state");
    let router = crate::testing::router(state, crate::Door::Socket);
    let widened = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(crate::setup::path(&root), widened).unwrap();
    let answer = crate::setup::status(&root, &auth, UnixSeconds::new(now_seconds())).unwrap();
    assert_eq!(
        serde_json::to_value(answer).unwrap(),
        serde_json::json!({"needed": true, "token_usable": false})
    );
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Wrong setup tokens whose identifier reads like the key of a login count under a key of
/// their own, so they cannot lock alice out of the logins from her uid. Found by review.
#[tokio::test]
async fn a_setup_token_cannot_spend_the_logins_of_a_uid() {
    let (_dir, state, _manager, _token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    for _ in 0..10 {
        let forged = tadoru_core::Secret::new(String::from("uid:1000 alice.not-the-secret"));
        let (status, body) = call(&router, redeem_as(&forged, "alice")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    let mut login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "alice", "password": "a wrong passphrase"}).to_string(),
        ))
        .unwrap();
    login.extensions_mut().insert(crate::Peer { uid: 1000 });
    let (status, body) = call(&router, login).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// The answer of `POST /api/setup` starts no session, so it carries no forgery token and no
/// end.
#[tokio::test]
async fn the_setup_answer_has_no_session() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = answered(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.get("csrf").is_none() && body.get("expires_at").is_none(),
        "{body}"
    );
}

/// A setup with a wrong token is refused in silence, so its log holds no part of the token, of
/// the name or of the password that it sent. Two tokens: one that does not read as a token,
/// `400`, and one with the identifier of the real token and a wrong secret, which goes through
/// the lookup and the check of the secret, `401`. A failed login after them writes its line
/// into the same capture, so the capture is live. Break: the body logged.
#[tokio::test]
async fn a_setup_with_a_wrong_token_logs_no_secret() {
    for json in [false, true] {
        setup_with_a_wrong_token(json).await;
    }
}

/// [`a_setup_with_a_wrong_token_logs_no_secret`] in the text form or the JSON form.
async fn setup_with_a_wrong_token(json: bool) {
    let (kept, _logging) = crate::testing::capture_as(json);
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (id, _) = token.expose().split_once('.').unwrap();
    for (sent, refused) in [
        (
            String::from("hunter2-token-that-is-wrong"),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{id}.hunter2wrongsecret"), StatusCode::UNAUTHORIZED),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": sent,
                    "user": "hunter2user",
                    "password": "hunter2 a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        let (status, body) = call(&socket, request).await;
        assert_eq!(status, refused, "{sent}: {body}");
    }
    let (status, body) = call(
        &socket,
        log_in_through("198.51.100.1", "nobody", "a long enough guess"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let logged = kept.text();
    assert!(logged.contains("a login failed"), "{json}: {logged}");
    assert!(!logged.contains("hunter2"), "{json}: {logged}");
}

/// A store that fails while `POST /api/setup` reads the token answers a 500 with no cause in
/// it, because a stranger reads it. The cause, the table `tokens` here, is in the log, and
/// the token and the password are not.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_reading_the_setup_token_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    state::auth::testing::break_table(&dir.path().join("state"), "tokens").unwrap();

    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_fixed_setup_500(&body, &kept, "the setup token could not be read", "tokens");
    assert_log_holds_no_secret(&kept, &token);
}

/// The same for the write of the account: the token reads, and the table `accounts` fails
/// inside the step that spends it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_writing_the_credential_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_fixed_setup_500(
        &body,
        &kept,
        "the credential of the first administrator could not be written",
        "accounts",
    );
    assert_log_holds_no_secret(&kept, &token);
}

#[cfg(debug_assertions)]
fn assert_fixed_setup_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
    assert!(
        body.contains("the server could not finish the setup. The log of the server says why"),
        "{body}"
    );
    for leaked in ["sqlite", table, "no such table", "database"] {
        assert!(!body.contains(leaked), "{leaked} in {body}");
    }
    let log = kept.text();
    assert!(
        log.lines()
            .any(|logged| logged.contains(line) && logged.contains(table)),
        "the line of the error names its cause: {log}"
    );
}

/// Each refusal that is a 500 answers the fixed detail with no cause, and a refusal the
/// caller caused, a name another account has, keeps its 409.
#[test]
fn a_refusal_of_setup_that_is_a_500_names_no_cause() {
    for (refusal, title) in [
        (
            Refusal::Store(state::StoreError::Failed {
                operation: "redeeming a setup token",
                problem: String::from("disk I/O at /var/lib/tadoru/state.sqlite"),
            }),
            "The credential could not be written",
        ),
        (
            Refusal::Hashing(String::from("out of memory in argon2")),
            "The password could not be hashed",
        ),
        (
            Refusal::Damaged(String::from("bad verifier $argon2id")),
            "The stored password could not be read",
        ),
    ] {
        let problem = unwritten_setup(refusal);
        assert_eq!(problem.status, 500, "{problem:?}");
        assert_eq!(problem.kind, "/problems/storage");
        assert_eq!(problem.title, title);
        assert_eq!(
            problem.detail,
            "the server could not finish the setup. The log of the server says why"
        );
    }
    let taken = unwritten_setup(Refusal::Store(state::StoreError::Refused {
        problem: String::from("name taken"),
    }));
    assert_eq!(taken.status, 409, "{taken:?}");
    assert_eq!(taken.kind, "/problems/refused");
    assert_eq!(taken.detail, "name taken");
}

/// A name this server will not carry is refused before the token is spent, so
/// a typo does not cost the installation its one token.
#[tokio::test]
async fn a_name_that_is_refused_does_not_spend_the_token() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let redeem = |user: &str, password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": user,
                    "password": password,
                })
                .to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&router, redeem("Alice", "a long enough passphrase")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("lower case"), "{body}");

    // A password too short to be one is refused for the same reason.
    let (status, body) = call(&router, redeem("alice", "short")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // And the token still works.
    let (status, body) = call(&router, redeem("alice", "a long enough passphrase")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A token nobody issued creates nothing. This is the defect review found: the
/// identity was written before the token was checked, so anybody who could
/// reach the socket could name themselves an administrator and be told 401.
#[tokio::test]
async fn a_token_nobody_issued_writes_nothing() {
    let (_dir, state, manager, _token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let invented = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": "abcdef.0011223344556677889900112233445566778899001122334455667788990011",
                "user": "intruder",
                "password": "a long enough passphrase",
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = call(&router, invented).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "an invented token became a revision"
    );
    assert!(
        auth.account_named("intruder").unwrap().is_none(),
        "an invented token made an account"
    );
}

/// A spent token cannot make a second administrator, under any name.
#[tokio::test]
async fn a_spent_token_cannot_make_a_second_administrator() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let redeem = |user: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": user,
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap()
    };

    assert_eq!(call(&router, redeem("alice")).await.0, StatusCode::OK);

    let (status, body) = call(&router, redeem("mallory")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        auth.account_named("mallory").unwrap().is_none(),
        "a spent token made another account"
    );
    assert_eq!(auth.accounts().unwrap().len(), 1);
    // And nothing about it was a configuration change.
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// The right setup token makes nobody an administrator while one can be there who logs in through a login provider.
/// The answer says so in words of its own, and a wrong token never reads them. Break: the answer of a wrong token.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_setup_token_waits_for_an_administrator_of_a_provider() {
    use state::auth::testing::{count_outside, put_outside_identity, put_sign_in_state};
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let by = tadoru_core::Acting::cli("root", "uid 0");
    let now = UnixSeconds::new(now_seconds());
    let role = tadoru_core::Role::Admin;
    let made = auth.create_account("ada", role, None, None, state::Vouch::Host, &by, now);
    let ada = made.unwrap().unwrap();
    let issuer = "https://login.home.example";
    put_outside_identity(&auth, "link", &ada.id, issuer, Some(now)).unwrap();

    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("logs in through a login provider"), "{body}");
    assert!(body.contains("tadoru accounts password"), "{body}");
    let forged = tadoru_core::Secret::new(String::from("aa.not-the-secret"));
    let (status, body) = call(&router, redeem_as(&forged, "alice")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("provider"), "{body}");
    assert_eq!(auth.accounts().unwrap().len(), 1);

    // The server knows the provider now, and it is off. So nobody can administer, and the token works.
    put_sign_in_state(&auth, None, Some([7; 16]), 30).unwrap();
    count_outside(&auth, true).unwrap();
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
