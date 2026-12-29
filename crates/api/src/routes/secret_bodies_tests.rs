//! The routes that take a password answer a body they cannot use with words that hold no part of
//! it. The words of serde for a value of the wrong type repeat the value, and the value can be the
//! password, which then goes back in the answer and from there into a log.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};

use crate::routes::tests::{call, signed};

/// A password sent as a number, as an array and as an object, each with a mark that the answer must
/// not hold.
fn wrong_shapes() -> [(serde_json::Value, &'static str); 3] {
    [
        (serde_json::json!(987_654_321_123_u64), "987654321123"),
        (serde_json::json!(["hunter2-in-an-array"]), "hunter2"),
        (
            serde_json::json!({"inner": "hunter2-in-an-object"}),
            "hunter2",
        ),
    ]
}

/// A JSON request of `method` at `path`, with the test token where `signed` says so.
fn json(method: &str, path: &str, body: &serde_json::Value, with_token: bool) -> Request<Body> {
    let builder = if with_token {
        signed()
    } else {
        Request::builder()
    };
    builder
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// The answer is 422 `unreadable-body`, and holds no part of the value that was sent.
async fn refused_without_the_value(router: &axum::Router, request: Request<Body>, mark: &str) {
    let (status, answer) = call(router, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("unreadable-body"), "{answer}");
    assert!(
        !answer.contains(mark),
        "the answer repeats the password: {answer}"
    );
}

/// Each route that takes a password or a proof refuses one of the wrong type with no part of it in the answer.
/// Break: read any of these bodies with `json_of` or `Body`.
#[tokio::test]
async fn a_password_of_the_wrong_type_is_not_repeated_in_the_answer() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let person = state.auth.clone();
    let router = crate::testing::router(state, crate::Door::Socket);
    let change = format!("/api/accounts/{}/password", tester.id);
    for (password, mark) in wrong_shapes() {
        let login = serde_json::json!({"user": "tester", "password": password});
        refused_without_the_value(&router, json("POST", "/api/session", &login, false), mark).await;

        let new = serde_json::json!({"password": password});
        refused_without_the_value(&router, json("PUT", &change, &new, true), mark).await;
        let current = serde_json::json!({"password": "a new long passphrase", "current": password});
        refused_without_the_value(&router, json("PUT", &change, &current, true), mark).await;

        let first = serde_json::json!({"name": "bob", "role": "viewer", "password": password});
        refused_without_the_value(&router, json("POST", "/api/accounts", &first, true), mark).await;
        let account = format!("/api/accounts/{}", tester.id);
        let group = "/api/account-groups/0123456789abcdef";
        let member = format!("{group}/members/{}", tester.id);
        for (method, path, mut body) in [
            (
                "POST",
                "/api/accounts",
                serde_json::json!({"name": "bob", "role": "admin"}),
            ),
            ("PATCH", &account, serde_json::json!({"role": "admin"})),
            (
                "PUT",
                &change,
                serde_json::json!({"password": "a new long passphrase"}),
            ),
            (
                "POST",
                "/api/account-groups",
                serde_json::json!({"name": "bobs", "role": "admin"}),
            ),
            ("PATCH", group, serde_json::json!({"role": "admin"})),
            ("PUT", &member, serde_json::json!({})),
        ] {
            body["proof"] = serde_json::json!({"password": password});
            refused_without_the_value(&router, json(method, path, &body, true), mark).await;
        }

        let mint = serde_json::json!({"label": "a script", "proof": {"password": password}});
        let mint = super::tests::person(&person)
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(mint.to_string()))
            .unwrap();
        refused_without_the_value(&router, mint, mark).await;
    }
}

/// The setup of the first administrator refuses a password, and a token, of the wrong type with no
/// part of it in the answer. Break: read the body with `Body`.
#[tokio::test]
async fn a_setup_with_a_password_of_the_wrong_type_does_not_repeat_it() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    for (value, mark) in wrong_shapes() {
        let password =
            serde_json::json!({"token": token.expose(), "user": "first", "password": value});
        refused_without_the_value(&router, json("POST", "/api/setup", &password, false), mark)
            .await;
        let wrong_token = serde_json::json!({
            "token": value,
            "user": "first",
            "password": "a long enough passphrase",
        });
        refused_without_the_value(
            &router,
            json("POST", "/api/setup", &wrong_token, false),
            mark,
        )
        .await;
    }
}

/// The setup refuses a name that it will not carry with no part of the name in the answer: a name
/// with a space, with an upper-case letter, and of 65 characters or more. A name there can be the
/// password, typed into the wrong field. Each is checked before the token, so a token that is not
/// one reaches the check too. Break: answer with the words of `check_name`, which quote the name and
/// the character.
#[tokio::test]
async fn a_setup_name_that_is_refused_is_not_repeated_in_the_answer() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let long = format!("hunter2{}", "x".repeat(60));
    let names = [
        ("my secret passphrase", "secret passphrase"),
        ("hunter2Upper", "hunter2"),
        (long.as_str(), "hunter2"),
    ];
    for presented in [token.expose(), "a.b"] {
        for (user, mark) in names {
            let body = serde_json::json!({
                "token": presented,
                "user": user,
                "password": "a long enough passphrase",
            });
            let (status, answer) = call(&router, json("POST", "/api/setup", &body, false)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert!(answer.contains("invalid-account"), "{answer}");
            assert!(
                !answer.contains(mark),
                "the answer repeats the name: {answer}"
            );
        }
    }
}

/// Whether the member on the second line of `body` is read from the text of the body itself. A read from a stream
/// has no such text to lend, so it fails there, at that member. A `String` member reads from a stream.
fn borrows_line_two<T: serde::de::DeserializeOwned>(body: &str) {
    assert!(
        serde_json::from_slice::<T>(body.as_bytes()).is_ok(),
        "{body}"
    );
    let line = serde_json::from_reader::<_, T>(body.as_bytes())
        .err()
        .map(|error| error.line());
    assert_eq!(line, Some(2), "{body}");
}

/// Each member of a body that holds a password, a code or the setup token is decoded from its own text, so no
/// buffer of `serde_json` holds a copy of it. Break: make one of these members a `String` again.
#[test]
fn no_secret_member_passes_a_buffer_of_serde() {
    use super::accounts::{NewAccount, NewPassword};
    use super::enrollment::FirstCode;
    use super::first_admin::Setup;
    use super::proof::Proof;
    use super::session::Login;

    borrows_line_two::<Setup>("{\n\"token\": \"t\",\n\"user\": \"u\", \"password\": \"p\"}");
    borrows_line_two::<Setup>("{\n\"password\": \"p\",\n\"user\": \"u\", \"token\": \"t\"}");
    borrows_line_two::<Login>("{\n\"password\": \"p\",\n\"user\": \"u\"}");
    borrows_line_two::<Login>("{\n\"code\": \"c\",\n\"user\": \"u\", \"password\": \"p\"}");
    borrows_line_two::<Proof>("{\n\"password\": \"p\"}");
    borrows_line_two::<Proof>("{\n\"code\": \"c\",\n\"password\": \"p\"}");
    borrows_line_two::<NewAccount>("{\n\"password\": \"p\",\n\"name\": \"n\", \"role\": \"r\"}");
    borrows_line_two::<NewPassword>("{\n\"password\": \"p\"}");
    borrows_line_two::<NewPassword>("{\n\"current\": \"c\",\n\"password\": \"p\"}");
    borrows_line_two::<NewPassword>("{\n\"code\": \"c\",\n\"password\": \"p\"}");
    borrows_line_two::<FirstCode>("{\n\"code\": \"c\",\n\"enrollment\": \"e\"}");
}

/// A change of a password written as a list is refused where it stops before `current`, as an object may leave that
/// member out and a list may not: a list that read would count a failed login where it was a body that does not read.
/// Break: give `current` a `default`.
#[test]
fn a_list_without_the_place_of_current_is_no_change_of_a_password() {
    use super::accounts::NewPassword;

    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    let read = |body: &str| {
        crate::problem::secret_json_of::<NewPassword>(&headers, body.as_bytes())
            .map(|asked| asked.current.is_some())
            .map_err(|problem| problem.status)
    };
    assert_eq!(read(r#"["a long enough passphrase"]"#), Err(422));
    assert_eq!(read(r#"["a long enough passphrase", null]"#), Ok(false));
    assert_eq!(
        read(r#"{"password": "a long enough passphrase"}"#),
        Ok(false)
    );
    assert_eq!(
        read(r#"{"password": "a long enough passphrase", "current": "p"}"#),
        Ok(true)
    );
}
