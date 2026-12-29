//! What a person must still have when the write comes, and who is no person.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use tadoru_core::{Acting, Role, UnixSeconds};

use crate::routes::now_seconds;
use crate::routes::tests::{call, person, person_until, signed};

const PASSWORD: &str = "a long enough passphrase";

/// A served socket door whose reads run on the thread of the request, so that their count says where a
/// request waits.
fn door() -> (tempfile::TempDir, crate::ApiState, axum::Router) {
    let (dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(crate::auth::Reads::inline());
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    (dir, state, router)
}

/// A request with a JSON body.
fn with_body(
    builder: axum::http::request::Builder,
    method: &str,
    uri: &str,
    body: &str,
) -> Request<Body> {
    builder
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// A mint with this password.
fn mint(builder: axum::http::request::Builder, password: &str) -> Request<Body> {
    let body = serde_json::json!({"label": "late", "proof": {"password": password}}).to_string();
    with_body(builder, "POST", "/api/tokens", &body)
}

/// A change of the own password of the tester.
fn own_password(
    state: &crate::ApiState,
    builder: axum::http::request::Builder,
    current: &str,
) -> Request<Body> {
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    let body = serde_json::json!({"password": "a new long passphrase", "current": current});
    let uri = format!("/api/accounts/{tester}/password");
    with_body(builder, "PUT", &uri, &body.to_string())
}

/// The type of a problem document.
fn kind(answer: &str) -> String {
    let problem: serde_json::Value = serde_json::from_str(answer).unwrap();
    problem["type"].as_str().unwrap().to_string()
}

/// Send `request`, run `between` while it waits for its turn at the hash, and give its answer. `probe` is the
/// same request with a wrong password, which makes the same reads and one failure.
async fn during<F: Future<Output = ()>>(
    state: &crate::ApiState,
    router: &axum::Router,
    probe: Request<Body>,
    request: impl FnOnce() -> Request<Body>,
    between: impl FnOnce() -> F,
) -> (StatusCode, String) {
    let reads = || state.auth_reads.started.load(Ordering::SeqCst);
    let before = reads();
    let (status, answer) = call(router, probe).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    let made = reads() - before;

    let all = u32::try_from(state.hashing.available_permits()).unwrap();
    let held = Arc::clone(&state.hashing)
        .acquire_many_owned(all)
        .await
        .unwrap();
    let start = reads();
    // Made after the probe, so a slow probe takes nothing from the life of a short session.
    let request = request();
    let waiting = tokio::spawn({
        let router = router.clone();
        async move { call(&router, request).await }
    });
    let waits = crate::testing::within(std::time::Duration::from_secs(4), || {
        reads() >= start + made
    });
    assert!(waits.await, "the request did not reach the hash");
    between().await;
    drop(held);
    waiting.await.unwrap()
}

/// Log out the session of `headers`.
async fn log_out(router: &axum::Router, headers: &HeaderMap) {
    let mut request = Request::builder()
        .method("DELETE")
        .uri("/api/session")
        .body(Body::empty())
        .unwrap();
    for name in ["cookie", "x-csrf-token"] {
        request.headers_mut().insert(name, headers[name].clone());
    }
    let (status, answer) = call(router, request).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
}

/// The role of the tester goes and comes back, which leaves the session and gives a new mark.
fn role_there_and_back(state: &crate::ApiState) {
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let other = match tester.role {
        Role::Viewer => Role::Operator,
        _ => Role::Viewer,
    };
    let now = UnixSeconds::new(now_seconds());
    let by = Acting::cli("test", "test");
    let admin = state
        .auth
        .create_account(
            "second",
            Role::Admin,
            None,
            Some(crate::testing::verifier()),
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap()
        .unwrap();
    assert_eq!(admin.role, Role::Admin);
    for role in [other, tester.role] {
        let change = state::Change {
            role: Some(role),
            ..state::Change::default()
        };
        let changed = state
            .auth
            .change_account(&tester.id, &change, state::Vouch::Host, &by, now)
            .unwrap();
        assert!(
            matches!(changed, state::Changed::Applied { .. }),
            "{changed:?}"
        );
    }
}

/// A bearer token makes no token: 403 `proof-needed`, with the right password, with none, with no body and
/// with a body that is not JSON, and beside a session cookie too. It counts nothing. A token that proves
/// nobody is 401 first, and a session without its forgery token gets the refusal of the guard. Break: ask
/// for a session after the body, or not at all.
#[tokio::test]
async fn a_bearer_token_makes_no_token() {
    let (_dir, state, router) = door();
    let before = state.auth.tokens().unwrap().len();
    let both =
        person(&state.auth).header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    let empty = signed()
        .method("POST")
        .uri("/api/tokens")
        .body(Body::empty())
        .unwrap();
    for request in [
        mint(signed(), PASSWORD),
        mint(signed(), "not the passphrase"),
        with_body(signed(), "POST", "/api/tokens", "{}"),
        with_body(signed(), "POST", "/api/tokens", "{not json"),
        empty,
        mint(both, PASSWORD),
    ] {
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert!(kind(&answer).ends_with("proof-needed"), "{answer}");
        // A session with no proof gets the same type with `setting`. No field of the body helps a token.
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert!(problem.get("setting").is_none(), "{answer}");
    }

    let nobody =
        Request::builder().header("authorization", format!("Bearer aaaa.{}", "0".repeat(64)));
    let (status, answer) = call(&router, mint(nobody, PASSWORD)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");

    let mut forged = mint(person(&state.auth), PASSWORD);
    forged.headers_mut().remove("x-csrf-token");
    let (status, answer) = call(&router, forged).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(!kind(&answer).ends_with("proof-needed"), "{answer}");

    assert_eq!(state.auth.tokens().unwrap().len(), before);
    assert_eq!(state.attempts.accounts_counted(), (0, false));
}

/// What happens to the person while the request waits for the hash.
#[derive(Debug, Clone, Copy)]
enum Between {
    Nothing,
    RoleThereAndBack,
    LogOut,
    TheEnd,
}

/// A mint and a change of the own password, whose person changes while the hash waits: 401 "Your account
/// changed", nothing written, and nothing counted either way, so the failures of before stay as they are.
/// The control goes through the same wait. Break: ask for the mark alone in the write, or settle the try as
/// a success before the write.
async fn writes_nothing(between: Between, minted: bool) {
    let name = format!("{between:?}, a mint: {minted}");
    let (_dir, state, router) = door();
    let ask = |builder, password: &str| {
        if minted {
            mint(builder, password)
        } else {
            own_password(&state, builder, password)
        }
    };
    let wrong = || ask(person(&state.auth), "not the passphrase");
    // Eight failures here and one of the probe, one below the limit.
    for _ in 0..8 {
        assert_eq!(
            call(&router, wrong()).await.0,
            StatusCode::UNAUTHORIZED,
            "{name}"
        );
    }
    let probe = wrong();
    let was = state
        .auth
        .account_named("tester")
        .unwrap()
        .unwrap()
        .verifier;
    let tokens = state.auth.tokens().unwrap().len();
    let sent = std::cell::OnceCell::new();
    let request = || {
        let ends = match between {
            Between::TheEnd => now_seconds() + 3,
            _ => now_seconds() + 600,
        };
        let request = ask(person_until(&state.auth, ends), PASSWORD);
        sent.set((request.headers().clone(), ends)).unwrap();
        request
    };
    let (status, answer) = during(&state, &router, probe, request, || async {
        let (headers, ends) = sent.get().unwrap();
        match between {
            Between::Nothing => {}
            Between::RoleThereAndBack => role_there_and_back(&state),
            Between::LogOut => log_out(&router, headers).await,
            Between::TheEnd => {
                let wait = std::time::Duration::from_secs(4);
                assert!(crate::testing::within(wait, || now_seconds() >= *ends).await);
            }
        }
    })
    .await;

    let now = state
        .auth
        .account_named("tester")
        .unwrap()
        .unwrap()
        .verifier;
    if matches!(between, Between::Nothing) {
        assert_eq!(status, StatusCode::OK, "{name}: {answer}");
        if minted {
            assert_eq!(state.auth.tokens().unwrap().len(), tokens + 1, "{name}");
        } else {
            assert_ne!(now, was, "{name}");
        }
        return;
    }
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {answer}");
    assert!(answer.contains("account changed"), "{name}: {answer}");
    assert_eq!(now, was, "{name}: a new password went in");
    assert_eq!(state.auth.tokens().unwrap().len(), tokens, "{name}");
    // Nine failures still: one more is a wrong password, and the next is past the limit.
    assert_eq!(
        call(&router, wrong()).await.0,
        StatusCode::UNAUTHORIZED,
        "{name}"
    );
    let (status, answer) = call(&router, wrong()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{name}: {answer}");
}

mod a_person_who_changed_during_the_hash_writes_nothing {
    use super::{Between, writes_nothing};

    #[tokio::test]
    async fn the_control_makes_a_token() {
        writes_nothing(Between::Nothing, true).await;
    }

    #[tokio::test]
    async fn the_control_changes_the_password() {
        writes_nothing(Between::Nothing, false).await;
    }

    #[tokio::test]
    async fn a_role_there_and_back_makes_no_token() {
        writes_nothing(Between::RoleThereAndBack, true).await;
    }

    #[tokio::test]
    async fn a_role_there_and_back_changes_no_password() {
        writes_nothing(Between::RoleThereAndBack, false).await;
    }

    #[tokio::test]
    async fn a_logout_makes_no_token() {
        writes_nothing(Between::LogOut, true).await;
    }

    #[tokio::test]
    async fn a_logout_changes_no_password() {
        writes_nothing(Between::LogOut, false).await;
    }

    #[tokio::test]
    async fn the_end_of_the_session_makes_no_token() {
        writes_nothing(Between::TheEnd, true).await;
    }

    #[tokio::test]
    async fn the_end_of_the_session_changes_no_password() {
        writes_nothing(Between::TheEnd, false).await;
    }
}

/// A token still changes the password of its own account with the current one, but not where somebody revokes
/// it while the hash waits. Break: leave the credential out of the condition.
#[tokio::test]
async fn a_token_revoked_during_the_hash_sets_no_password() {
    let (_dir, state, router) = door();
    let was = state
        .auth
        .account_named("tester")
        .unwrap()
        .unwrap()
        .verifier;
    let id = crate::testing::TOKEN.split_once('.').unwrap().0;
    let probe = own_password(&state, signed(), "not the passphrase");
    let request = || own_password(&state, signed(), PASSWORD);
    let (status, answer) = during(&state, &router, probe, request, || async {
        let revoke = person(&state.auth)
            .method("DELETE")
            .uri(format!("/api/tokens/{id}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, revoke).await.0, StatusCode::NO_CONTENT);
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(
        state
            .auth
            .account_named("tester")
            .unwrap()
            .unwrap()
            .verifier,
        was
    );
}

#[cfg(debug_assertions)]
#[path = "second_factor_tests.rs"]
mod second_factor;

#[cfg(debug_assertions)]
#[path = "code_tests.rs"]
mod code;

#[path = "ways_tests.rs"]
mod ways;
