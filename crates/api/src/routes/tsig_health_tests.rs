//! The fault of the key file of TSIG in the health report: one word of a closed set, and only for
//! a caller with a credential.

use super::*;

/// A GET of `/api/health` on `router`, with `headers`: the status and the body.
async fn health_of(
    router: &axum::Router,
    headers: &[(&str, String)],
) -> (axum::http::StatusCode, String) {
    let mut request = axum::http::Request::builder().uri("/api/health");
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let (status, _, body) =
        crate::zones::tests::call(router, request.body(axum::body::Body::empty()).unwrap()).await;
    (status, body)
}

fn with_fault(
    state: crate::ApiState,
    fault: Option<tadoru_core::TsigFileFault>,
) -> crate::ApiState {
    crate::ApiState {
        tsig_keys: Some(crate::Published::new(std::sync::Arc::new(
            arc_swap::ArcSwap::from_pointee(fault),
        ))),
        ..state
    }
}

/// With a published fault, a TCP door with no credential gives `{"live":true}` alone, a credential
/// that proves nobody gives 401, and a viewer and the socket give the word alone. With no fault,
/// and with nothing published, the key is absent.
/// Break: leave the member out of the report, give it to the answer with no credential, or show
/// it where no fault is published.
#[tokio::test]
async fn an_unreadable_key_file_is_named_by_its_word_to_a_caller_with_a_credential() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let faulty = with_fault(state.clone(), Some(tadoru_core::TsigFileFault::WrongMode));
    let tcp = crate::testing::router(faulty.clone(), crate::Door::Api);
    let (status, body) = health_of(&tcp, &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#)
    );
    let wrong = [("authorization", String::from("Bearer not-a-token"))];
    let (status, body) = health_of(&tcp, &wrong).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("wrong_mode"), "{body}");

    let bearer = [("authorization", format!("Bearer {viewer}"))];
    let socket = crate::testing::router(faulty, crate::Door::Socket);
    for (router, headers) in [(&tcp, &bearer[..]), (&socket, &[][..])] {
        let (status, body) = health_of(router, headers).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            health["tsig_keys"],
            serde_json::json!({"reason": "wrong_mode"}),
            "{health}"
        );
    }

    for quiet in [with_fault(state.clone(), None), state] {
        let socket = crate::testing::router(quiet, crate::Door::Socket);
        let (status, body) = health_of(&socket, &[]).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(health.get("live").is_some(), "{health}");
        assert!(health.get("tsig_keys").is_none(), "{health}");
    }
}

/// Each word of the schema, from each fault, written here by hand, and the same as the word of the
/// fault, which the log line gives.
/// Break: map two faults to one word, or misspell one.
#[test]
fn each_fault_of_the_key_file_gives_its_word_in_the_schema() {
    use tadoru_core::TsigFileFault;
    let words = [
        (TsigFileFault::Link, "link"),
        (TsigFileFault::NotAFile, "not_a_file"),
        (TsigFileFault::WrongOwner, "wrong_owner"),
        (TsigFileFault::WrongMode, "wrong_mode"),
        (TsigFileFault::TooLarge, "too_large"),
        (TsigFileFault::Unread, "unread"),
        (TsigFileFault::NotToml, "not_toml"),
        (TsigFileFault::Version, "version"),
        (TsigFileFault::BadEntry, "bad_entry"),
        (TsigFileFault::Duplicate, "duplicate"),
        (TsigFileFault::TooMany, "too_many"),
        (TsigFileFault::DirectoryLink, "directory_link"),
        (
            TsigFileFault::DirectoryNotADirectory,
            "directory_not_a_directory",
        ),
        (TsigFileFault::DirectoryWrongOwner, "directory_wrong_owner"),
        (TsigFileFault::DirectoryWrongMode, "directory_wrong_mode"),
        (TsigFileFault::DirectoryUnread, "directory_unread"),
        (TsigFileFault::Unsettled, "unsettled"),
    ];
    assert_eq!(words.map(|(fault, _)| fault), TsigFileFault::ALL);
    for (fault, word) in words {
        assert_eq!(
            serde_json::to_value(TsigKeysReason::from(fault)).unwrap(),
            serde_json::json!(word)
        );
        assert_eq!(fault.word(), word);
    }
}

/// The document names the schema of the member and its 17 words, which the console reads.
/// Break: leave a word out of the schema, or the member out of `Health`.
#[test]
fn the_document_holds_the_member_and_its_words() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    assert_eq!(
        schemas["Health"]["properties"]["tsig_keys"]["$ref"], "#/components/schemas/TsigKeysHealth",
        "{}",
        schemas["Health"]
    );
    assert_eq!(
        schemas["TsigKeysHealth"]["required"],
        serde_json::json!(["reason"])
    );
    let words: Vec<&str> = schemas["TsigKeysReason"]["enum"]
        .as_array()
        .map(|words| words.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(words.len(), 17, "{words:?}");
    for fault in tadoru_core::TsigFileFault::ALL {
        assert!(words.contains(&fault.word()), "{}", fault.word());
    }
}
