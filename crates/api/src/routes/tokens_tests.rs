#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::routes::*;
use axum::body::Body;
use axum::http::Request;

use crate::routes::tests::{call, get, served, signed};

/// A token is shown once, works, and stops working when it is revoked.
#[tokio::test]
async fn a_token_is_shown_once_and_revoked_by_deletion() {
    let (_dir, router, _) = served();

    let request = signed()
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"label":"a script"}"#))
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
