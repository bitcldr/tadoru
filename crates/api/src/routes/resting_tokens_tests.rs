//! The token of an account from outside with no password: what it answers while no login of its person counts, what
//! that counts and logs, and what the health says before.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::Request;
use serde_json::Value;
use state::auth::testing::{count_outside, put_outside_identity, put_sign_in_state};
use tadoru_core::Role;

use crate::routes::tests::{call, get, signed};
use crate::routes::*;

const DAY: i64 = 86_400;
const HOME: &str = "https://login.home.example";

/// A served API door with `visitor`, an administrator with no password whom the provider let in now, and a token of it.
struct Visit {
    _dir: tempfile::TempDir,
    state: crate::ApiState,
    router: axum::Router,
    visitor: String,
    id: String,
    /// The whole token, as a script sends it.
    token: String,
}

impl Visit {
    fn new() -> Self {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = &state.auth;
        let made = auth.create_account(
            "visitor",
            Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("root", "uid 0"),
            UnixSeconds::new(100),
        );
        let visitor = made.unwrap().unwrap().id;
        put_sign_in_state(auth, Some(HOME), Some([7; 16]), 30).unwrap();
        count_outside(auth, true).unwrap();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let mut visit = Self {
            _dir,
            state,
            router,
            visitor,
            id: String::new(),
            token: String::new(),
        };
        visit.logs_in(Some(now_seconds()));
        (visit.id, visit.token) = visit.token(None);
        visit
    }

    fn logs_in(&self, at: Option<i64>) {
        let at = at.map(UnixSeconds::new);
        put_outside_identity(&self.state.auth, "link", &self.visitor, HOME, at).unwrap();
    }

    /// A new token of the visitor that ends at `end`: its id and the whole of it.
    fn token(&self, end: Option<i64>) -> (String, String) {
        let (presented, whole) = tadoru_core::Presented::generate();
        let token = state::Token {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(self.visitor.clone()),
            created_at: UnixSeconds::new(100),
            expires_at: end.map(UnixSeconds::new),
            spent_at: None,
        };
        let by = tadoru_core::Acting::server();
        let at = UnixSeconds::new(100);
        self.state.auth.put_token(&token, &by, at).unwrap();
        (presented.id, whole.expose().to_string())
    }

    /// The status and the type of an answer to `token`.
    async fn asks(&self, token: &str) -> (u16, String) {
        let request = Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&self.router, request).await;
        let body: Value = serde_json::from_str(&body).unwrap();
        let kind = body["type"].as_str().unwrap_or_default().to_string();
        (status.as_u16(), kind)
    }

    /// The id of the token with a secret that is not its own.
    fn wrong(&self) -> String {
        format!("{}.{}", self.id, "ab".repeat(32))
    }
}

fn rests() -> (u16, String) {
    (401, String::from("/problems/outside-login-needed"))
}

fn unknown() -> (u16, String) {
    (401, String::from("/problems/unauthenticated"))
}

fn works() -> (u16, String) {
    (200, String::new())
}

/// The next request after the provider went off, said no, or the days ran out has the answer, and the next one after
/// a login works again. Only a right secret of a token that did not end gets it. Breaks: the rule left out, a type for
/// a wrong secret or an ended token, an answer that is kept.
#[tokio::test]
async fn a_right_token_says_that_its_person_has_to_log_in() {
    let of = Visit::new();
    let (_, ended) = of.token(Some(now_seconds() - 10));
    assert_eq!(of.asks(&of.token).await, works());
    let auth = &of.state.auth;
    let steps: [&dyn Fn(); 4] = [
        &|| count_outside(auth, false).unwrap(),
        &|| put_sign_in_state(auth, None, Some([7; 16]), 30).unwrap(),
        &|| of.logs_in(None),
        &|| of.logs_in(Some(now_seconds() - 30 * DAY)),
    ];
    for (step, away) in steps.into_iter().enumerate() {
        away();
        assert_eq!(of.asks(&of.token).await, rests(), "{step}");
        assert_eq!(of.asks(&of.wrong()).await, unknown(), "{step}");
        assert_eq!(of.asks(&ended).await, unknown(), "{step}");
        count_outside(auth, true).unwrap();
        put_sign_in_state(auth, Some(HOME), Some([7; 16]), 30).unwrap();
        of.logs_in(Some(now_seconds()));
        assert_eq!(of.asks(&of.token).await, works(), "{step}");
    }
}

/// A script that goes on with a token that rests locks nobody out, and it clears no failure of its token. Breaks: the
/// answer counts as a failed try, or as a good one.
#[tokio::test]
async fn a_token_that_rests_counts_as_no_try() {
    let of = Visit::new();
    count_outside(&of.state.auth, false).unwrap();
    for _ in 0..9 {
        assert_eq!(of.asks(&of.wrong()).await, unknown());
    }
    for _ in 0..40 {
        assert_eq!(of.asks(&of.token).await, rests());
    }
    assert_eq!(call(&of.router, get("/api/server")).await.0, StatusCode::OK);
    assert_eq!(of.asks(&of.wrong()).await, unknown());
    assert_eq!(of.asks(&of.token).await.0, 429, "ten wrong secrets");
}

/// The log has the account and the reason once a minute, and nothing of the token. Breaks: no line, a line for each
/// request, the token in it.
#[test]
fn a_token_that_rests_writes_one_line() {
    let mut named = None;
    let log = crate::node_secrets::tests::traced(false, || async {
        let of = Visit::new();
        count_outside(&of.state.auth, false).unwrap();
        for _ in 0..3 {
            assert_eq!(of.asks(&of.token).await, rests());
        }
        named = Some((of.visitor.clone(), of.token.clone()));
    });
    let (visitor, token) = named.unwrap();
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("A new login there makes"))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("WARN") && lines[0].contains(&visitor),
        "{lines:?}"
    );
    let secret = token.split_once('.').unwrap().1;
    assert!(!log.contains(secret));
}

/// The health names the account to an administrator in the 7 days before its tokens rest, and to nobody else. A
/// token that rests is no credential for it. Breaks: a longer span, the list for each caller, the id of a token.
#[tokio::test]
async fn the_health_names_the_accounts_whose_tokens_rest_soon() {
    let of = Visit::new();
    let socket = crate::testing::router(of.state.clone(), crate::Door::Socket);
    let health = async |request: axum::http::request::Builder| {
        let request = request.uri("/api/health").body(Body::empty()).unwrap();
        let (status, body) = call(&socket, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains(&of.id), "{body}");
        let mut body: Value = serde_json::from_str(&body).unwrap();
        body["tokens_resting_soon"].take()
    };
    assert_eq!(health(signed()).await, Value::Null);
    let at = now_seconds() - 23 * DAY - 60;
    of.logs_in(Some(at));
    let named = serde_json::json!([
        {"account": "visitor", "tokens": 1, "rests_at": at + 30 * DAY}
    ]);
    assert_eq!(health(signed()).await, named);
    assert_eq!(health(Request::builder()).await, Value::Null);
    let by = |token: &str| Request::builder().header("authorization", format!("Bearer {token}"));
    assert_eq!(health(by(&of.token)).await, named);

    count_outside(&of.state.auth, false).unwrap();
    assert_eq!(health(signed()).await, Value::Null, "it rests already");
    assert_eq!(health(by(&of.token)).await, Value::Null);
}

/// An operator reads the health and gets no name. Break: the list for each account that reads the server.
#[tokio::test]
async fn an_operator_gets_no_name_of_an_account_that_rests_soon() {
    let of = Visit::new();
    of.logs_in(Some(now_seconds() - 29 * DAY));
    let change = state::Change {
        role: Some(Role::Operator),
        ..state::Change::default()
    };
    let by = tadoru_core::Acting::cli("root", "uid 0");
    let at = UnixSeconds::new(200);
    let auth = &of.state.auth;
    let changed = auth.change_account(&of.visitor, &change, state::Vouch::Host, &by, at);
    assert!(matches!(changed, Ok(state::Changed::Applied { .. })));
    let request = |token: &str| {
        Request::builder()
            .uri("/api/health")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let (status, body) = call(&of.router, request(&of.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("revision") && !body.contains("tokens_resting_soon"),
        "{body}"
    );
    let (_, body) = call(&of.router, get("/api/health")).await;
    assert!(body.contains("tokens_resting_soon"), "{body}");
}
