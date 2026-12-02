//! The count of the failed logins of each account over every address, through the routes that
//! check a password: a login, and the change of one's own password. The count only reports, so
//! every answer stays the one of the keys of the address and the name.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::UnixSeconds;
use tower::ServiceExt as _;

/// What the line of the threshold says.
const ALARM: &str = "reached the threshold of an hour";

/// The status of one request.
async fn status_of(router: &axum::Router, request: Request<Body>) -> StatusCode {
    router.clone().oneshot(request).await.unwrap().status()
}

/// A login of `user` with `password`, from the client `client` behind the trusted test proxy.
fn log_in(client: &str, user: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .header("x-forwarded-for", client)
        .body(Body::from(
            serde_json::json!({"user": user, "password": password}).to_string(),
        ))
        .unwrap()
}

/// A served API door that trusts the test peer, `192.0.2.9`, to name the client, and whose
/// account `tester` has the password `the right passphrase`. The router, the state and the id of
/// `tester`.
fn door() -> (tempfile::TempDir, axum::Router, crate::ApiState, String) {
    let (dir, state, manager, _) = crate::testing::served();
    let path = manager.roots().config.path.join("node.toml");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("trust-the-peer").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("node.toml"),
                    content: format!("api_trust = [\"192.0.2.0/24\"]\n{text}"),
                },
            },
            300,
        )
        .unwrap();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("the right passphrase")).unwrap();
    let by = state::Actor::nobody("test");
    state
        .auth
        .set_password(&tester.id, &verifier, None, &by, UnixSeconds::new(100))
        .unwrap();
    the_test_token_again(&state.auth, &tester.id);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    (dir, router, state, tester.id)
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
    auth.put_token(&token, None, UnixSeconds::new(100)).unwrap();
}

/// The lines of the threshold in what `kept` holds.
fn alarms(kept: &crate::testing::Kept) -> Vec<String> {
    let text = kept.text();
    text.lines()
        .filter(|line| line.contains(ALARM))
        .map(str::to_owned)
        .collect()
}

/// `count` wrong passwords at `user` from `client`, each answered 401.
async fn guess(router: &axum::Router, client: &str, user: &str, count: usize) {
    for _ in 0..count {
        let wrong = log_in(client, user, "a wrong passphrase");
        assert_eq!(status_of(router, wrong).await, StatusCode::UNAUTHORIZED);
    }
}

/// Five addresses guess at one account, ten of them below the limit of each. The 49 guesses
/// write no line, and a good login between them answers 200 and clears nothing: the 50th guess
/// writes the one line of the threshold, which names the account. A good login after it answers
/// 200, so nothing waits. Break: a `log_in` that does not count the account, or a good login
/// that clears its count.
#[tokio::test]
async fn failed_logins_from_many_addresses_at_one_account_log_once() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, _state, _) = door();
    for client in [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ] {
        guess(&router, client, "tester", 10).await;
    }
    guess(&router, "198.51.100.5", "tester", 9).await;
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    let right = log_in("198.51.100.6", "tester", "the right passphrase");
    assert_eq!(status_of(&router, right).await, StatusCode::OK);
    guess(&router, "198.51.100.7", "tester", 1).await;
    let lines = alarms(&kept);
    assert_eq!(lines.len(), 1, "{}", kept.text());
    assert!(lines[0].contains("account=tester"), "{}", lines[0]);
    let right = log_in("198.51.100.8", "tester", "the right passphrase");
    assert_eq!(status_of(&router, right).await, StatusCode::OK);
}

/// Six `/64`s of one `/48` guess nine times each, each at an account of its own. That is 54
/// failures from one `/48`, inside every limit of an address, and no line of the threshold,
/// because no account has more than nine. Break: a count by address rather than by account.
#[tokio::test]
async fn failures_at_many_accounts_from_one_network_do_not_log() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, state, _) = door();
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("another passphrase")).unwrap();
    let by = state::Actor::nobody("test");
    for n in 1..=6 {
        let name = format!("user{n}");
        let role = tadoru_core::Role::Viewer;
        let made = state.auth.create_account(
            &name,
            role,
            None,
            Some(&verifier),
            &by,
            UnixSeconds::new(100),
        );
        made.unwrap();
        guess(&router, &format!("2001:db8:1:{n}::1"), &name, 9).await;
    }
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    assert_eq!(state.attempts.accounts_counted(), (6, false));
}

/// A wrong current password on the change of one's own password counts toward the same
/// threshold as a login: ten of them and forty failed logins write the line. Break: a change of
/// one's own password that does not count the account.
#[tokio::test]
async fn a_wrong_current_password_counts_toward_the_threshold() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, _state, tester) = door();
    for _ in 0..10 {
        let change = Request::builder()
            .method("PUT")
            .uri(format!("/api/accounts/{tester}/password"))
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.20")
            .body(Body::from(
                serde_json::json!({
                    "password": "the second passphrase",
                    "current": "not the right passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(status_of(&router, change).await, StatusCode::UNAUTHORIZED);
    }
    for client in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        guess(&router, client, "tester", 10).await;
    }
    guess(&router, "198.51.100.4", "tester", 9).await;
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    guess(&router, "198.51.100.4", "tester", 1).await;
    assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
}

/// A change of one's own password that names no current password is refused as a wrong one is,
/// and counts against the limits, but it is no guess at the password: fifty of them, from five
/// addresses, write no line of the threshold and add no count of the account. Break: a count of
/// every refused change of one's own password.
#[tokio::test]
async fn a_change_with_no_current_password_counts_no_guess() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, state, tester) = door();
    for n in 1..=5 {
        for _ in 0..10 {
            let change = Request::builder()
                .method("PUT")
                .uri(format!("/api/accounts/{tester}/password"))
                .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
                .header("content-type", "application/json")
                .header("x-forwarded-for", format!("198.51.100.{n}"))
                .body(Body::from(
                    serde_json::json!({"password": "the second passphrase"}).to_string(),
                ))
                .unwrap();
            assert_eq!(status_of(&router, change).await, StatusCode::UNAUTHORIZED);
        }
    }
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    assert_eq!(state.attempts.accounts_counted(), (0, false));
}

/// Failed logins of names with no account all count in one entry, so a stranger adds no entry
/// with names of its own. Break: an entry for each typed name.
#[tokio::test]
async fn names_with_no_account_share_one_entry() {
    let (_dir, router, state, _) = door();
    for name in ["nobody", "noone", "nothing"] {
        guess(&router, "198.51.100.30", name, 1).await;
    }
    assert_eq!(state.attempts.accounts_counted(), (1, true));
}
