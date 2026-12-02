//! The tests of the `exposure` list of the health report.

use super::*;

/// The `exposure` list of a health answer, or `null` where the answer has none.
async fn exposure(router: &axum::Router) -> serde_json::Value {
    let (status, body) = call(router, get("/api/health")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    health["exposure"].clone()
}

/// A change of `node.toml` through the API, answered 200.
async fn change(router: &axum::Router, body: &str) {
    let request = signed()
        .method("PATCH")
        .uri("/api/node")
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let (status, answer) = call(router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The health answer names nothing on the default node, whose listener is on loopback. A listener
/// at a global address beside one at `192.168.1.2` gets one entry for each private range of the
/// default list of IPv4, with the setting, the address, the range and the reason, and the private
/// listener none.
/// A list of every IPv4 address gives one entry for that listener in their place, and a bypass of
/// every IPv6 address one with no address. Breaks: leave the field out of the answer, read the
/// node of another revision, or name the address of a bypass.
#[tokio::test]
async fn health_names_each_list_that_lets_in_the_internet() {
    let (_dir, router, _) = served();
    assert_eq!(exposure(&router).await, serde_json::Value::Null);

    change(&router, r#"{"listen": ["192.168.1.2:53", "1.2.3.4:53"]}"#).await;
    let private = |range: &str| {
        serde_json::json!({
            "setting": "allow_recursion",
            "address": "1.2.3.4:53",
            "range": range,
            "reason": "private_range",
        })
    };
    assert_eq!(
        exposure(&router).await,
        serde_json::json!([
            private("127.0.0.0/8"),
            private("10.0.0.0/8"),
            private("172.16.0.0/12"),
            private("192.168.0.0/16"),
            private("169.254.0.0/16"),
        ])
    );

    change(
        &router,
        r#"{"allow_recursion": ["0.0.0.0/0"], "rate_bypass": ["::/0"]}"#,
    )
    .await;
    assert_eq!(
        exposure(&router).await,
        serde_json::json!([
            {
                "setting": "allow_recursion",
                "address": "1.2.3.4:53",
                "range": "0.0.0.0/0",
                "reason": "every_public_address",
            },
            {"setting": "rate_bypass", "range": "::/0", "reason": "every_public_address"},
        ])
    );
}

/// A TCP door gives a caller with no credential `Liveness` alone, so it names no list there.
/// Break: put the field on the open answer.
#[tokio::test]
async fn the_open_answer_of_a_door_names_no_list() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    change(&socket, r#"{"listen": ["1.2.3.4:53"]}"#).await;
    assert_ne!(exposure(&socket).await, serde_json::Value::Null);
    let door = crate::testing::router(state, crate::Door::Api);
    let (status, body) = call(
        &door,
        Request::get("/api/health").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, r#"{"live":true}"#);
}

/// The words of the two enums of an entry, as the document gives them.
#[test]
fn the_words_of_an_entry_are_those_of_the_document() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let values = |name: &str| document["components"]["schemas"][name]["enum"].clone();
    assert_eq!(
        values("ExposureSetting"),
        serde_json::json!(["allow_recursion", "rate_bypass"])
    );
    assert_eq!(
        values("ExposureReason"),
        serde_json::json!(["private_range", "every_public_address"])
    );
}
