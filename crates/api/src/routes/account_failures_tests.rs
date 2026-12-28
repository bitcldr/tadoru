//! The count of the failed logins of each account over every address, through the routes that
//! check a password: a login, and the change of one's own password. Past the count, a login from
//! a prefix that did not log in to the account lately waits, and every other answer stays the one
//! of the keys of the address and the name.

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
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("node.toml"),
                    content: format!("api_trust = [\"192.0.2.0/24\"]\n{text}"),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("the right passphrase")).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    state
        .auth
        .set_password(
            &tester.id,
            &verifier,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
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
    auth.put_token(
        &token,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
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

/// Ten addresses guess at one account, each below its limit. The 99 guesses write no line, and a
/// good login between them answers 200 and clears nothing: the 100th guess writes the one line of
/// the threshold, which names the account. A good login after it from the address of the good
/// login before answers 200. Break: a `log_in` that does not count the account, or a good login
/// that clears its count.
#[tokio::test]
async fn failed_logins_from_many_addresses_at_one_account_log_once() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, _state, _) = door();
    for n in 1..=9 {
        guess(&router, &format!("198.51.100.{n}"), "tester", 10).await;
    }
    guess(&router, "198.51.100.10", "tester", 9).await;
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    let right = log_in("198.51.100.11", "tester", "the right passphrase");
    assert_eq!(status_of(&router, right).await, StatusCode::OK);
    guess(&router, "198.51.100.12", "tester", 1).await;
    let lines = alarms(&kept);
    assert_eq!(lines.len(), 1, "{}", kept.text());
    assert!(lines[0].contains("account=tester"), "{}", lines[0]);
    let right = log_in("198.51.100.11", "tester", "the right passphrase");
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
    let by = tadoru_core::Acting::cli("test", "test");
    for n in 1..=6 {
        let name = format!("user{n}");
        let role = tadoru_core::Role::Viewer;
        let made = state.auth.create_account(
            &name,
            role,
            None,
            Some(&verifier),
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        );
        made.unwrap().unwrap();
        guess(&router, &format!("2001:db8:1:{n}::1"), &name, 9).await;
    }
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    assert_eq!(state.attempts.accounts_counted(), (6, false));
}

/// A wrong current password on the change of one's own password counts toward the same
/// threshold as a login: ten of them and ninety failed logins write the line. Break: a change of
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
    for n in 1..=8 {
        guess(&router, &format!("198.51.100.{n}"), "tester", 10).await;
    }
    guess(&router, "198.51.100.9", "tester", 9).await;
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    guess(&router, "198.51.100.9", "tester", 1).await;
    assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
}

/// A wrong password on a new token counts once on each count: ten of them and ninety failed logins from
/// other addresses write the line of the threshold, no sooner, and ten of them and twenty failed logins at
/// other names use up the address. Break: count the account twice, or leave out the key of the address.
#[tokio::test]
async fn a_wrong_password_of_a_new_token_counts_once_on_each_count() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, state, _tester) = door();
    let mint = || {
        let mut request = crate::routes::tests::person(&state.auth)
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.20")
            .body(Body::from(
                r#"{"proof": {"password": "not the right passphrase"}}"#,
            ))
            .unwrap();
        // The cookie of a TCP door has another name than the one of the socket.
        let cookie = request.headers()["cookie"].to_str().unwrap();
        let cookie = format!("__Host-{cookie}").parse().unwrap();
        request.headers_mut().insert("cookie", cookie);
        request
    };
    for _ in 0..10 {
        assert_eq!(status_of(&router, mint()).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        status_of(&router, mint()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for name in ["one", "two"] {
        guess(&router, "198.51.100.20", name, 10).await;
    }
    let past = log_in("198.51.100.20", "three", "a wrong passphrase");
    assert_eq!(
        status_of(&router, past).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for n in 1..=8 {
        guess(&router, &format!("198.51.100.{n}"), "tester", 10).await;
    }
    guess(&router, "198.51.100.9", "tester", 9).await;
    assert!(alarms(&kept).is_empty(), "{}", kept.text());
    guess(&router, "198.51.100.9", "tester", 1).await;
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

/// The status and the body of one request.
async fn answer_of(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, serde_json::Value) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let status = answer.status();
    let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// `count` failed logins at the account `id`, named `name`, counted as a login counts them,
/// without the hash of a login.
fn failed_at(state: &crate::ApiState, id: &str, name: &str, count: u32) {
    for _ in 0..count {
        state.attempts.account_failed(Some((id, name)));
    }
}

/// What the 429 of the count of an account says.
const AFAR: &str = "this name had too many failed logins in the last hour, from every address \
                    together, and this address has not logged in with it in the last 30 days. Log \
                    in from an address that has, or try again within the hour";

/// 100 failed logins from 100 prefixes, each its first, refuse the 101st from a new prefix with
/// 429, with the right password too and before any hash. The 100th, from a new prefix at 99
/// failures, still answers 401. A name with no account gets the same answers, so they tell
/// nothing of which names are real. Break: no call of `account_open` in `log_in`, `>` for `>=`
/// in the count, or no `name_failed` for a name with no account.
#[tokio::test]
async fn a_hundred_failures_from_a_hundred_prefixes_refuse_a_new_prefix() {
    let (_dir, router, _state, _) = door();
    for name in ["tester", "nobody"] {
        for n in 1..=100 {
            guess(&router, &format!("198.51.{n}.1"), name, 1).await;
        }
        for password in ["a wrong passphrase", "the right passphrase"] {
            let (status, body) = answer_of(&router, log_in("203.0.113.1", name, password)).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{name}: {body}");
            assert_eq!(body["detail"], AFAR, "{name}");
            assert_eq!(body["type"], "/problems/too-many-attempts", "{name}");
        }
    }
}

/// Past the count, a prefix that logged in to the account lately still logs in, with the right
/// password, and a wrong password from it answers 401 as before. Another prefix waits. Break: no
/// read of the known prefixes, or no `account_succeeded` in `log_in`.
#[tokio::test]
async fn a_prefix_with_a_recent_success_still_logs_in() {
    let (_dir, router, state, tester) = door();
    let owner = "2001:db8:7:1::5";
    let right = log_in(owner, "tester", "the right passphrase");
    assert_eq!(status_of(&router, right).await, StatusCode::OK);
    failed_at(&state, &tester, "tester", 100);
    // Another address of the same `/64` is the same prefix.
    let right = log_in("2001:db8:7:1::9", "tester", "the right passphrase");
    assert_eq!(status_of(&router, right).await, StatusCode::OK);
    guess(&router, owner, "tester", 1).await;
    let elsewhere = log_in("2001:db8:7:2::5", "tester", "the right passphrase");
    assert_eq!(
        status_of(&router, elsewhere).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A success clears no count of the account: past the count, a stranger who logs in to an account
/// of their own from a prefix, and the owner who logs in from another, leave the stranger's prefix
/// waiting at the account of the owner. Break: a success that clears the count, or the prefixes of
/// every account in one list.
#[tokio::test]
async fn a_success_clears_no_count_of_the_account() {
    let (_dir, router, state, tester) = door();
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("another passphrase")).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    state
        .auth
        .create_account(
            "mallory",
            tadoru_core::Role::Viewer,
            None,
            Some(&verifier),
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    failed_at(&state, &tester, "tester", 100);
    let own = log_in("203.0.113.66", "mallory", "another passphrase");
    assert_eq!(status_of(&router, own).await, StatusCode::OK);
    let owner = log_in("198.51.100.1", "tester", "the right passphrase");
    assert_eq!(
        status_of(&router, owner).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for password in ["a wrong passphrase", "the right passphrase"] {
        let stranger = log_in("203.0.113.66", "tester", password);
        assert_eq!(
            status_of(&router, stranger).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        state.attempts.accounts_past(),
        vec![(String::from("tester"), 100)]
    );
}

/// The socket keeps its count: past the count of the account, a login on the socket answers 200,
/// and a wrong one there answers 401 and counts under the key of the name on the socket, as before.
/// Break: a socket held to the count of the account.
#[tokio::test]
async fn the_socket_still_logs_in_past_the_count() {
    let (_dir, _router, state, tester) = door();
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    failed_at(&state, &tester, "tester", 150);
    let on_socket = |password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": password}).to_string(),
            ))
            .unwrap()
    };
    let right = on_socket("the right passphrase");
    assert_eq!(status_of(&socket, right).await, StatusCode::OK);
    let wrong = on_socket("a wrong passphrase");
    assert_eq!(status_of(&socket, wrong).await, StatusCode::UNAUTHORIZED);
    assert_eq!(state.attempts.count("name socket unknown tester"), (1, 0));
}

/// `GET /api/health` lists an account past the count to an admin, with its failures, and not
/// before: at 99 the field is absent. A viewer reads no such field. Break: no field, a list of
/// every counted account, or the names for every role.
#[tokio::test]
async fn health_lists_an_account_past_the_count_to_an_admin() {
    let health = || {
        Request::builder()
            .uri("/api/health")
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .header("x-forwarded-for", "198.51.100.40")
            .body(Body::empty())
            .unwrap()
    };
    let (_dir, router, state, tester) = door();
    failed_at(&state, &tester, "tester", 99);
    let (status, body) = answer_of(&router, health()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("guessed_accounts").is_none(), "{body}");
    failed_at(&state, &tester, "tester", 1);
    let (_, body) = answer_of(&router, health()).await;
    assert_eq!(
        body["guessed_accounts"],
        serde_json::json!([{"account": "tester", "failures": 100}])
    );

    let (_dir, viewer, _manager, _) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let tester = viewer.auth.account_named("tester").unwrap().unwrap();
    failed_at(&viewer, &tester.id, "tester", 100);
    let router = crate::testing::router(viewer, crate::Door::Api);
    let (status, body) = answer_of(&router, health()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.get("live").is_some() && body.get("guessed_accounts").is_none(),
        "{body}"
    );
}

/// `door` again, with reads of the accounts inline, so a test can tell from the count of the reads
/// that a login read its account and waits for the hash.
fn door_with_inline_reads() -> (tempfile::TempDir, axum::Router, crate::ApiState, String) {
    let (dir, _router, mut state, tester) = door();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    (dir, router, state, tester)
}

/// The reads of the accounts that `state` started.
fn reads(state: &crate::ApiState) -> usize {
    state
        .auth_reads
        .started
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// Every permit of the hash of `state`, held until the guard drops.
async fn every_permit(state: &crate::ApiState) -> tokio::sync::OwnedSemaphorePermit {
    let all = u32::try_from(state.hashing.available_permits()).unwrap();
    std::sync::Arc::clone(&state.hashing)
        .acquire_many_owned(all)
        .await
        .unwrap()
}

/// Logins that passed the count at 99 and wait for the hash meet it again with the permit: 20
/// logins from 20 prefixes, half with the right password, wait while the count reaches 100, and
/// all answer 429 once the permits come free. None hashes, so the count stays at 100. Break: no
/// second `account_open` after the permit.
#[tokio::test]
async fn a_queue_of_logins_meets_the_count_after_its_wait() {
    let (_dir, router, state, tester) = door_with_inline_reads();
    failed_at(&state, &tester, "tester", 99);
    let held = every_permit(&state).await;
    let start = reads(&state);
    let waiting: Vec<_> = (1..=20)
        .map(|n| {
            let password = if n % 2 == 0 {
                "the right passphrase"
            } else {
                "a wrong passphrase"
            };
            let request = log_in(&format!("198.51.{n}.7"), "tester", password);
            let router = router.clone();
            tokio::spawn(async move { status_of(&router, request).await })
        })
        .collect();
    assert!(
        crate::testing::within(std::time::Duration::from_secs(4), || reads(&state)
            >= start + 20)
        .await,
        "the logins did not reach the hash"
    );
    failed_at(&state, &tester, "tester", 1);
    drop(held);
    for login in waiting {
        assert_eq!(login.await.unwrap(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(
        state.attempts.accounts_past(),
        vec![(String::from("tester"), 100)]
    );
}

/// A login whose session does not start keeps no prefix: the password changes while the login
/// waits for the hash, so it answers 401, and once the account passes the count, its prefix waits
/// with the new password. Break: `account_succeeded` before `start_session`.
#[tokio::test]
async fn a_login_whose_session_does_not_start_keeps_no_prefix() {
    let (_dir, router, state, tester) = door_with_inline_reads();
    let held = every_permit(&state).await;
    let start = reads(&state);
    let request = log_in("198.51.100.77", "tester", "the right passphrase");
    let waiting = tokio::spawn({
        let router = router.clone();
        async move { status_of(&router, request).await }
    });
    assert!(
        crate::testing::within(std::time::Duration::from_secs(4), || reads(&state) > start).await,
        "the login did not reach the hash"
    );
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("a newer passphrase")).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    state
        .auth
        .set_password(
            &tester,
            &verifier,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(200),
        )
        .unwrap();
    drop(held);
    assert_eq!(waiting.await.unwrap(), StatusCode::UNAUTHORIZED);
    assert_eq!(state.attempts.accounts_kept(&tester), 0);
    failed_at(&state, &tester, "tester", 100);
    let again = log_in("198.51.100.77", "tester", "a newer passphrase");
    assert_eq!(
        status_of(&router, again).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A refused login counts a failure on the keys of its address, and none on its name: 30 refused
/// logins from one address answer the 429 of the count of the account, and the 31st the 429 of
/// the address, which asks to wait. Break: no failure for a refusal.
#[tokio::test]
async fn refused_logins_reach_the_limit_of_their_address() {
    let (_dir, router, state, tester) = door();
    failed_at(&state, &tester, "tester", 100);
    for n in 0..30 {
        let (status, body) = answer_of(
            &router,
            log_in("203.0.113.9", "tester", "a wrong passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{n}: {body}");
        assert_eq!(body["detail"], AFAR, "{n}");
    }
    let (status, body) = answer_of(
        &router,
        log_in("203.0.113.9", "tester", "a wrong passphrase"),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(
        body["detail"].as_str().unwrap().starts_with("wait "),
        "{body}"
    );
    assert_eq!(state.attempts.count("login 203.0.113.9"), (30, 0));
    assert_eq!(
        state.attempts.accounts_past(),
        vec![(String::from("tester"), 100)]
    );
}

/// The account `name` with the password `password`, made in the store of `state`, and its id.
fn account_of(state: &crate::ApiState, name: &str, password: &str) -> String {
    let verifier = tadoru_core::hash_password(&tadoru_core::Secret::new(password)).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    state
        .auth
        .create_account(
            name,
            tadoru_core::Role::Viewer,
            None,
            Some(&verifier),
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap()
        .id
}

/// A prefix counts only for the password that it logged in with, whatever sets the next one: past
/// the count, the prefix that logged in with the old password waits with the new one, after a new
/// password through the API and after one written to the store beside the server, as
/// `tadoru accounts` writes it. Break: a kept prefix that counts for any password.
#[tokio::test]
async fn a_new_password_by_any_path_leaves_the_prefix_waiting() {
    let (_dir, router, state, _) = door();
    for (name, through_the_api) in [("mallory", true), ("trudy", false)] {
        let id = account_of(&state, name, "another passphrase");
        let own = log_in("203.0.113.66", name, "another passphrase");
        assert_eq!(status_of(&router, own).await, StatusCode::OK);
        assert_eq!(state.attempts.accounts_kept(&id), 1, "{name}");
        if through_the_api {
            let body = serde_json::json!({"password": "a third long passphrase", "proof": {"password": "the right passphrase"}}).to_string();
            let change = super::super::tests::person_on_tcp(&state.auth)
                .method("PUT")
                .uri(format!("/api/accounts/{id}/password"))
                .header("content-type", "application/json")
                .header("x-forwarded-for", "198.51.100.40")
                .body(Body::from(body))
                .unwrap();
            assert_eq!(status_of(&router, change).await, StatusCode::OK, "{name}");
        } else {
            let verifier =
                tadoru_core::hash_password(&tadoru_core::Secret::new("a third long passphrase"))
                    .unwrap();
            let by = tadoru_core::Acting::cli("test", "test");
            state
                .auth
                .set_password(
                    &id,
                    &verifier,
                    None,
                    state::Vouch::Host,
                    &by,
                    UnixSeconds::new(200),
                )
                .unwrap();
        }
        failed_at(&state, &id, name, 100);
        let again = log_in("203.0.113.66", name, "a third long passphrase");
        assert_eq!(
            status_of(&router, again).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{name}"
        );
    }
}

/// A login keeps the permit of the hash until the count of the account has its failure: with one
/// permit and the count at 99, two wrong logins that wait at once answer 401 and then 429, and the
/// count is 100. Break: the permit goes when the hash ends, before the failure is counted.
#[tokio::test]
async fn the_permit_stays_until_the_failure_is_counted() {
    let (_dir, _router, mut state, tester) = door();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    state.hashing = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    failed_at(&state, &tester, "tester", 99);
    let held = every_permit(&state).await;
    let start = reads(&state);
    let waiting: Vec<_> = ["198.51.100.81", "198.51.100.82"]
        .into_iter()
        .map(|client| {
            let request = log_in(client, "tester", "a wrong passphrase");
            let router = router.clone();
            tokio::spawn(async move { status_of(&router, request).await })
        })
        .collect();
    assert!(
        crate::testing::within(std::time::Duration::from_secs(4), || reads(&state)
            >= start + 2)
        .await,
        "the logins did not reach the hash"
    );
    drop(held);
    let mut statuses = Vec::new();
    for login in waiting {
        statuses.push(login.await.unwrap());
    }
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        vec![StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS]
    );
    assert_eq!(
        state.attempts.accounts_past(),
        vec![(String::from("tester"), 100)]
    );
}

/// A change of one's own password proves the new password from the address of its client, as a
/// login does: past the count, after an own change from one address, a login from it with the new
/// password answers 200, and one from another address 429. Break: no `account_succeeded` after an
/// own change.
#[tokio::test]
async fn an_own_change_of_the_password_keeps_its_address() {
    let (_dir, router, state, tester) = door();
    failed_at(&state, &tester, "tester", 100);
    let body = serde_json::json!({
        "password": "the second passphrase",
        "current": "the right passphrase",
    })
    .to_string();
    let change = Request::builder()
        .method("PUT")
        .uri(format!("/api/accounts/{tester}/password"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.70")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(status_of(&router, change).await, StatusCode::OK);
    let here = log_in("203.0.113.70", "tester", "the second passphrase");
    assert_eq!(status_of(&router, here).await, StatusCode::OK);
    let elsewhere = log_in("203.0.113.71", "tester", "the second passphrase");
    assert_eq!(
        status_of(&router, elsewhere).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// An admin who sets the password of another account adds no trust to that account: past the
/// count, after the admin sets it from one address, a login to that account from the same address
/// with the new password answers 429. Break: keep the address of any change, not of an own change
/// alone.
#[tokio::test]
async fn a_password_that_an_admin_sets_keeps_no_address() {
    let (_dir, router, state, _) = door();
    let id = account_of(&state, "mallory", "another passphrase");
    failed_at(&state, &id, "mallory", 100);
    let body = serde_json::json!({"password": "a third long passphrase", "proof": {"password": "the right passphrase"}}).to_string();
    let change = super::super::tests::person_on_tcp(&state.auth)
        .method("PUT")
        .uri(format!("/api/accounts/{id}/password"))
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.72")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(status_of(&router, change).await, StatusCode::OK);
    assert_eq!(state.attempts.accounts_kept(&id), 0);
    let login = log_in("203.0.113.72", "mallory", "a third long passphrase");
    assert_eq!(
        status_of(&router, login).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// The hundredth failed login at an account in an hour writes one row, and the failures before and after
/// it write none. A name with no account writes none at all. Break: write a row for each failure.
#[tokio::test]
async fn the_alarm_of_an_account_is_one_row_of_the_audit() {
    let (_dir, _router, state, id) = door();
    let guesses = |state: &crate::ApiState| {
        let rows = state.auth.session_acts(100).unwrap();
        rows.into_iter()
            .filter(|row| row.action == "login-guessed")
            .collect::<Vec<_>>()
    };
    for _ in 0..150 {
        crate::auth::login_failed(&state, None);
    }
    for _ in 0..99 {
        crate::auth::login_failed(&state, Some((&id, "tester")));
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(guesses(&state).len(), 0);
    for _ in 0..50 {
        crate::auth::login_failed(&state, Some((&id, "tester")));
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while guesses(&state).is_empty() && std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let rows = guesses(&state);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account, id);
    assert_eq!(
        rows[0].detail.as_deref(),
        Some("100 failed logins in an hour")
    );
}

/// Ten requests with the cookie of before from one address: the session with its new secret still works from another
/// address. From the first address it waits, though the secret is good, and a success elsewhere does not clear that.
/// Breaks, each alone: one count for all addresses, no count of the session.
#[tokio::test]
async fn an_old_cookie_locks_the_session_out_from_its_own_address_alone() {
    let (_dir, router, state, tester) = door();
    let (secret, old) = [(); 2].map(|()| tadoru_core::Secret::generate(32)).into();
    let now = crate::routes::now_seconds();
    let session = state::Session {
        id: String::from("feedfacecafe"),
        verifier: tadoru_core::hash_token(&secret),
        account: tester.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now),
        expires_at: UnixSeconds::new(now + 600),
    };
    let mark = state.auth.account(&tester).unwrap().unwrap().mark;
    let stands = state::LoginStands::new(&mark, None);
    let started = state.auth.start_session(&session, stands, None).unwrap();
    assert!(started.is_done());
    let ask = |client: &str, secret: &tadoru_core::Secret| {
        let name = crate::auth::cookie_name(crate::Door::Api);
        let request = Request::builder()
            .uri("/api/session")
            .header("x-forwarded-for", client)
            .header("cookie", format!("{name}=feedfacecafe.{}", secret.expose()))
            .body(Body::empty())
            .unwrap();
        status_of(&router, request)
    };
    let (here, there) = ("198.51.100.7", "198.51.100.8");
    for _ in 0..10 {
        assert_eq!(ask(here, &old).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(ask(here, &old).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ask(there, &secret).await, StatusCode::OK);
    assert_eq!(ask(here, &secret).await, StatusCode::TOO_MANY_REQUESTS);
}
