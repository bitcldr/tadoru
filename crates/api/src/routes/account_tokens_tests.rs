#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use state::{Grants, Holder};
use tadoru_core::rights::Level;
use tadoru_core::{Acting, Role, UnixSeconds};

use super::super::now_seconds;
use super::super::tests::{call, get, person, signed};
use crate::guard::zone_tests::{on, send};
use crate::{ApiState, Door};

/// The password of every account of the test server that has one.
const PASSWORD: &str = "a long enough passphrase";
const DAY: i64 = 24 * 60 * 60;

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    /// The socket, for the sessions of `tester`.
    socket: axum::Router,
    /// The network, for the requests of a token.
    network: axum::Router,
    /// A `limited` account with no password and `modify` on `static.test`.
    script: String,
}

fn served() -> Served {
    let (dir, state, _manager) = crate::zones::tests::four_zones_state(Role::Admin);
    let by = Acting::cli("test", "test");
    let script = state
        .auth
        .create_account(
            "script",
            Role::Limited,
            None,
            None,
            state::Vouch::Host,
            &by,
            at(100),
        )
        .unwrap()
        .unwrap();
    let grants = on("static.test", Level::Modify);
    let set = state.auth.set_own_rights(
        Holder::Account(&script.id),
        &grants,
        &Grants::default(),
        state::Vouch::Host,
        &by,
        at(100),
    );
    set.unwrap();
    Served {
        _dir: dir,
        socket: crate::testing::router(state.clone(), Door::Socket),
        network: crate::testing::router(state.clone(), Door::Api),
        state,
        script: script.id,
    }
}

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

fn post(builder: axum::http::request::Builder, account: &str, body: &Value) -> Request<Body> {
    builder
        .method("POST")
        .uri(format!("/api/accounts/{account}/tokens"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn right() -> Value {
    json!({"proof": {"password": PASSWORD}})
}

impl Served {
    /// The answer to a new session of `tester`.
    async fn mint(&self, account: &str, body: &Value) -> (StatusCode, Value) {
        let request = post(person(&self.state.auth), account, body);
        let (status, answer) = call(&self.socket, request).await;
        (status, serde_json::from_str(&answer).unwrap_or(Value::Null))
    }

    async fn token(&self, account: &str, body: &Value) -> Value {
        let (status, made) = self.mint(account, body).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        made
    }

    fn tokens(&self) -> usize {
        self.state.auth.tokens().unwrap().len()
    }

    async fn by_token(
        &self,
        token: &str,
        (method, path): (Method, &str),
        body: &str,
    ) -> (StatusCode, String) {
        let headers = [
            ("content-type", "application/json"),
            ("idempotency-key", "k1"),
        ];
        let (status, _, body) = send(&self.network, token, (&method, path), &headers, body).await;
        (status, body)
    }
}

/// An account with no password takes a token that works with the rights of the account, and not with
/// those of its maker. The list and the history name the two. Break: make the token for the caller, or
/// leave out the maker.
#[tokio::test]
async fn a_script_account_works_with_its_own_rights() {
    let one = served();
    let made = one.token(&one.script, &right()).await;
    let token = made["token"].as_str().unwrap();
    assert!(made.get("expires_at").is_none(), "{made}");

    let records = "/api/zones/static-zone/records";
    let add = r#"{"add": ["new.static.test. 300 IN A 192.0.2.44"]}"#;
    let (status, body) = one.by_token(token, (Method::POST, records), add).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other = "/api/zones/dynamic-zone/records";
    let (status, body) = one.by_token(token, (Method::GET, other), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = one
        .by_token(token, (Method::GET, "/api/accounts"), "")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let tester = one.state.auth.account_named("tester").unwrap().unwrap();
    // The owner of the token reads who made it.
    let (status, listed) = one.by_token(token, (Method::GET, "/api/tokens"), "").await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(!listed.contains(token), "the list carried the token itself");
    let rows: Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
    assert_eq!(
        rows[0]["made_by"],
        json!({"id": tester.id, "name": "tester"}),
        "{rows}"
    );
    assert!(rows[0]["last_used_at"].as_i64().is_some(), "{rows}");

    let (status, history) = call(&one.socket, get("/api/accounts/history?limit=1000")).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let page: Value = serde_json::from_str(&history).unwrap();
    let rows = page["changes"].as_array().or(page.as_array()).unwrap();
    let row = rows
        .iter()
        .find(|row| row["action"] == "token" && row.to_string().contains("\"script\""))
        .unwrap_or_else(|| panic!("no row of the token: {history}"));
    assert!(row.to_string().contains("tester"), "{row}");
}

/// A token of the own account names no maker.
#[tokio::test]
async fn a_token_of_the_own_account_names_no_maker() {
    let one = served();
    let tester = one.state.auth.account_named("tester").unwrap().unwrap();
    let made = one.token(&tester.id, &right()).await;
    let (status, listed) = call(&one.socket, get("/api/tokens")).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let rows: Value = serde_json::from_str(&listed).unwrap();
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == made["id"])
        .unwrap();
    assert!(row.get("made_by").is_none(), "{row}");
}

/// The end is the number of days from now, of 1 to 3,650, and a token is refused at its end. Break:
/// take any number of days, or leave the end out of the row.
#[tokio::test]
async fn a_token_ends_after_the_days_that_were_asked() {
    let one = served();
    for days in [1, 3650] {
        let body = json!({"proof": {"password": PASSWORD}, "expires_in_days": days});
        let before = now_seconds();
        let made = one.token(&one.script, &body).await;
        let ends = made["expires_at"].as_i64().unwrap();
        assert!(
            (before + days * DAY..=now_seconds() + days * DAY).contains(&ends),
            "{days} days: {ends}"
        );
        let id = made["id"].as_str().unwrap();
        let stored = one.state.auth.tokens().unwrap();
        let stored = stored.iter().find(|token| token.id == id).unwrap();
        assert_eq!(stored.expires_at, Some(at(ends)));
    }
    let held = one.tokens();
    for days in [-1, 0, 3651] {
        let body = json!({"proof": {"password": PASSWORD}, "expires_in_days": days});
        let (status, answer) = one.mint(&one.script, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{days} {answer}");
        assert_eq!(answer["setting"], "expires_in_days", "{answer}");
    }
    assert_eq!(one.tokens(), held);

    for (ends, wanted) in [
        (now_seconds() + 600, StatusCode::OK),
        (now_seconds(), StatusCode::UNAUTHORIZED),
    ] {
        let (presented, whole) = tadoru_core::Presented::generate();
        let row = state::Token {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(one.script.clone()),
            created_at: at(100),
            expires_at: Some(at(ends)),
            spent_at: None,
        };
        one.state
            .auth
            .put_token(&row, &Acting::server(), at(100))
            .unwrap();
        let path = (Method::GET, "/api/tokens");
        let (status, body) = one.by_token(whole.expose(), path, "").await;
        assert_eq!(status, wanted, "{body}");
    }
}

/// A field that the body does not have is refused by both routes, so a misspelled number of days gives no
/// token with no end. A very long id is no account. Break: take any field.
#[tokio::test]
async fn a_body_with_an_unknown_field_makes_no_token() {
    let one = served();
    let held = one.tokens();
    let body = json!({"proof": {"password": PASSWORD}, "expires_in_day": 90});
    let (status, answer) = one.mint(&one.script, &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/unreadable-body", "{answer}");
    let own = person(&one.state.auth)
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, answer) = call(&one.socket, own).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (status, answer) = one.mint(&"a".repeat(2000), &right()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(one.tokens(), held);
}

/// The largest answer that shows a token fits its buffer, which never grows.
#[test]
fn the_largest_new_token_fits_its_answer() {
    let (presented, whole) = tadoru_core::Presented::generate();
    let created = super::super::tokens::Created {
        id: presented.id,
        token: crate::tsig_keys::ShownSecret::new(zeroize::Zeroizing::new(
            whole.expose().to_string(),
        )),
        expires_at: Some(at(i64::MIN)),
    };
    let answer = super::super::tokens::shown_once(created);
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.headers()["content-type"], "application/json");
}

/// Only an administrator by a session, with the own password, makes one. A caller with no `admin` gets
/// the same answer for an account that is there and for one that is not. Break: look at the account
/// before the right, or read the body of a token.
#[tokio::test]
async fn only_an_administrator_with_a_session_makes_one() {
    let one = served();
    let held = one.tokens();

    for account in [one.script.as_str(), "no-such-account"] {
        let (status, answer) = call(&one.socket, post(signed(), account, &right())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert!(answer.contains("proof-needed"), "{answer}");
    }
    // A token is refused before the body is read, so a bad body tells it nothing.
    let bad = json!({"nonsense": true});
    let (status, answer) = call(&one.socket, post(signed(), &one.script, &bad)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");

    let (status, answer) = one.mint(&one.script, &json!({"label": "x"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let wrong = json!({"proof": {"password": "not the passphrase"}});
    let (status, answer) = one.mint(&one.script, &wrong).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(one.state.attempts.accounts_counted(), (1, false));

    // `tester` is an operator, and another account is the administrator.
    let by = Acting::server();
    one.state
        .auth
        .create_account(
            "root",
            Role::Admin,
            None,
            Some("a-verifier"),
            state::Vouch::Host,
            &by,
            at(100),
        )
        .unwrap()
        .unwrap();
    let tester = one.state.auth.account_named("tester").unwrap().unwrap();
    let change = state::Change {
        role: Some(Role::Operator),
        ..state::Change::default()
    };
    one.state
        .auth
        .change_account(&tester.id, &change, state::Vouch::Host, &by, at(100))
        .unwrap();
    let mut answers = Vec::new();
    for account in [one.script.as_str(), "no-such-account"] {
        let (status, answer) = one.mint(account, &right()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        answers.push(answer);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(one.tokens(), held);
}

/// An account that is off is 409 and one that is not there is 404, and neither counts as a guess.
#[tokio::test]
async fn an_account_that_cannot_take_one() {
    let one = served();
    let held = one.tokens();
    let (status, answer) = one.mint("no-such-account", &right()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    let change = state::Change {
        disabled: Some(true),
        ..state::Change::default()
    };
    one.state
        .auth
        .change_account(
            &one.script,
            &change,
            state::Vouch::Host,
            &Acting::server(),
            at(100),
        )
        .unwrap();
    let (status, answer) = one.mint(&one.script, &right()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.to_string().contains("account-off"), "{answer}");
    assert_eq!(one.tokens(), held);
    assert_eq!(one.state.attempts.accounts_counted().0, 0);
}

/// An administrator who loses the role while the password is checked gets no token. The permits of the
/// hash are held, so the request waits after its reads. Break: write the token with `put_token`.
#[tokio::test]
async fn a_role_taken_during_the_check_makes_no_token() {
    let mut one = served();
    one.state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    one.socket = crate::testing::router(one.state.clone(), Door::Socket);
    let by = Acting::server();
    one.state
        .auth
        .create_account(
            "root",
            Role::Admin,
            None,
            Some("a-verifier"),
            state::Vouch::Host,
            &by,
            at(100),
        )
        .unwrap()
        .unwrap();
    let reads = |one: &Served| {
        one.state
            .auth_reads
            .started
            .load(std::sync::atomic::Ordering::SeqCst)
    };

    let before = reads(&one);
    one.token(&one.script, &right()).await;
    // The last read of a request, the judge of a code, comes after the hash.
    let per_request = reads(&one) - before - 1;
    let held_tokens = one.tokens();

    let all = u32::try_from(one.state.hashing.available_permits()).unwrap();
    let held = std::sync::Arc::clone(&one.state.hashing)
        .acquire_many_owned(all)
        .await
        .unwrap();
    let request = post(person(&one.state.auth), &one.script, &right());
    let router = one.socket.clone();
    let before = reads(&one);
    let waiting = tokio::spawn(async move { call(&router, request).await });
    let gate = async {
        while reads(&one) - before < per_request {
            assert!(!waiting.is_finished(), "the request ended before the hash");
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), gate)
        .await
        .expect("the request did not reach the hash");

    let tester = one.state.auth.account_named("tester").unwrap().unwrap();
    let change = state::Change {
        role: Some(Role::Operator),
        ..state::Change::default()
    };
    one.state
        .auth
        .change_account(&tester.id, &change, state::Vouch::Host, &by, at(100))
        .unwrap();
    drop(held);

    let (status, answer) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert!(answer.contains("Your account changed"), "{answer}");
    assert_eq!(one.tokens(), held_tokens);
    assert_eq!(one.state.attempts.accounts_counted().0, 0);
}
