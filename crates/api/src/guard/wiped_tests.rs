//! The rows whose body holds a password or a code ([`Route::wiped`]).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Acting, Role, Secret, UnixSeconds};
use tower::ServiceExt as _;

use super::*;
use crate::routes::tests::{call, person};

/// Through the real router, the handler of each wiped row gets the buffer of the guard itself, once. A handler that
/// takes its body as `Bytes` says nothing and fails here. Break: copy the body before the handler, or take it as
/// `Bytes` in one handler.
#[tokio::test]
async fn the_handler_of_each_wiped_row_gets_the_buffer_of_the_guard() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Admin);
    let router = crate::testing::router(state.clone(), Door::Socket);
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    for route in ROUTES.iter().filter(|route| route.wiped) {
        let path = route
            .path
            .replace("{account}", &tester)
            .replace("{group}", "0123456789abcdef")
            .replace("{name}", "x")
            .replace("{id}", "root");
        // The word of the kernel alone serves the import of a key, so it comes with no session.
        let builder = if route.socket_alone {
            Request::builder()
        } else {
            person(&state.auth)
        };
        let mut request = builder
            .method(route.method.clone())
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let handed = Handed::default();
        request.extensions_mut().insert(handed.clone());
        request
            .extensions_mut()
            .insert(crate::Local { uid: 0, pid: None });
        let (status, answer) = call(&router, request).await;
        let handed = handed.0.lock().unwrap().clone();
        assert_eq!(
            handed,
            [true],
            "{} {}: {status} {answer}",
            route.method,
            route.path
        );
    }
}

/// The names of a member of a body that can hold a password, a code or another secret.
const SECRET_NAMES: [&str; 7] = [
    "password", "current", "code", "proof", "token", "value", "secret",
];

/// The names of the members of `schema` and of all that it holds.
fn members(document: &serde_json::Value, schema: &serde_json::Value, found: &mut Vec<String>) {
    match schema {
        serde_json::Value::Object(object) => {
            if let Some(name) = object.get("$ref").and_then(serde_json::Value::as_str) {
                let name = name.trim_start_matches('#');
                members(document, document.pointer(name).unwrap(), found);
            }
            if let Some(properties) = object.get("properties").and_then(|one| one.as_object()) {
                found.extend(properties.keys().cloned());
            }
            // An example is a value and not a schema.
            for (key, inner) in object {
                if key != "example" && key != "examples" {
                    members(document, inner, found);
                }
            }
        }
        serde_json::Value::Array(list) => {
            for inner in list {
                members(document, inner, found);
            }
        }
        _ => {}
    }
}

/// Each operation of the document whose body has a member with a name of [`SECRET_NAMES`] is a wiped row, or is in
/// the list here with the reason. A line of the list that no operation needs fails too. Break: make one of these rows
/// a plain change again.
#[test]
fn a_body_with_a_password_or_a_code_is_wiped() {
    // Method, path, and why the body holds no secret.
    const PLAIN: &[(&str, &str, &str)] = &[];
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let mut plain = Vec::new();
    for (path, operations) in document["paths"].as_object().unwrap() {
        for (method, operation) in operations.as_object().unwrap() {
            let mut found = Vec::new();
            members(&document, &operation["requestBody"], &mut found);
            if !found
                .iter()
                .any(|name| SECRET_NAMES.contains(&name.as_str()))
            {
                continue;
            }
            let method = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            if !row(&method, path).unwrap().wiped {
                plain.push((method.to_string(), path.clone()));
            }
        }
    }
    plain.sort();
    let mut listed: Vec<_> = PLAIN
        .iter()
        .map(|(method, path, _why)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    listed.sort();
    assert_eq!(plain, listed);
}

/// A login with the password that fills the limit of its row still works.
#[tokio::test]
async fn the_longest_password_still_logs_in() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Admin);
    let router = crate::testing::router(state.clone(), Door::Socket);
    let login =
        |password: &str| serde_json::json!({"user": "tester", "password": password}).to_string();
    let password = "p".repeat(SMALL_BODY - login("").len());

    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier = tadoru_core::hash_password(&Secret::new(password.clone())).unwrap();
    let by = Acting::cli("test", "test");
    let now = UnixSeconds::new(crate::routes::now_seconds());
    let set = state
        .auth
        .set_password(&tester.id, &verifier, None, state::Vouch::Host, &by, now);
    assert!(
        matches!(set, Ok(state::Replaced::Applied { .. })),
        "{set:?}"
    );

    let text = login(&password);
    assert_eq!(text.len(), SMALL_BODY);
    let request = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(text))
        .unwrap();
    let (status, answer) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// Logins that declare no length, send one byte and stall hold one byte each of the open budget, not the limit of
/// their row, so 256 of them leave room for a login. Break: take the limit of the row for a wiped body.
#[tokio::test]
async fn logins_that_send_one_byte_leave_the_open_budget() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), Door::Api);
    let login = |body: Body| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(body)
            .unwrap()
    };
    let count = OPEN_BUDGET / SMALL_BODY;
    let held: Vec<_> = (0..count)
        .map(|_| {
            let router = router.clone();
            let request = login(Body::new(super::tests::Parts::trickle(1)));
            tokio::spawn(async move { router.oneshot(request).await.unwrap().status() })
        })
        .collect();
    for _ in 0..1000 {
        if state.bodies.left().0 == OPEN_BUDGET - count {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(state.bodies.left().0, OPEN_BUDGET - count);
    let body = r#"{"user": "tester", "password": "a wrong passphrase"}"#;
    let (status, answer) = call(&router, login(Body::from(body))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    for one in &held {
        one.abort();
    }
    for one in held {
        assert!(one.await.unwrap_err().is_cancelled());
    }
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}
