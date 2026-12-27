//! The entry of an unreadable secret of the node in the health report: words of closed sets alone,
//! and only for a caller with a credential.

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

fn with_problems(
    state: crate::ApiState,
    problems: Vec<tadoru_core::SecretProblem>,
) -> crate::ApiState {
    crate::ApiState {
        secrets: Some(crate::Published::new(std::sync::Arc::new(
            arc_swap::ArcSwap::from_pointee(problems),
        ))),
        ..state
    }
}

/// With a published problem, a TCP door with no credential gives `{"live":true}` alone, a
/// credential that proves nobody gives 401, and a credential and the socket give the entry with
/// the name and the word alone. With no problem, the key is absent.
/// Break: leave the list out of the report, or give it to the answer with no credential.
#[tokio::test]
async fn an_unreadable_secret_is_named_by_its_word_to_a_caller_with_a_credential() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let problems = vec![
        tadoru_core::SecretProblem {
            name: tadoru_core::NodeSecret::TlsPkcs12Password.into(),
            fault: tadoru_core::SecretFault::WrongMode,
        },
        tadoru_core::SecretProblem {
            name: tadoru_core::NodeSecret::OutboundProxyPassword.into(),
            fault: tadoru_core::SecretFault::Unsettled,
        },
        tadoru_core::SecretProblem {
            name: tadoru_core::SharedSecret::OidcClientSecret.into(),
            fault: tadoru_core::SecretFault::HardLink,
        },
    ];
    let state = with_problems(state, problems);
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, body) = health_of(&tcp, &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#)
    );
    let wrong = [("authorization", String::from("Bearer not-a-token"))];
    let (status, body) = health_of(&tcp, &wrong).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("tls_pkcs12_password"), "{body}");
    assert!(!body.contains("outbound_proxy_password"), "{body}");
    assert!(!body.contains("oidc_client_secret"), "{body}");

    let bearer = [("authorization", format!("Bearer {viewer}"))];
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    for (router, headers) in [(&tcp, &bearer[..]), (&socket, &[][..])] {
        let (status, body) = health_of(router, headers).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            health["secrets"],
            serde_json::json!([
                {"name": "tls_pkcs12_password", "reason": "wrong_mode"},
                {"name": "outbound_proxy_password", "reason": "unsettled"},
                {"name": "oidc_client_secret", "reason": "hard_link"},
            ]),
            "{health}"
        );
    }

    let quiet = with_problems(state, Vec::new());
    let (status, body) = health_of(&crate::testing::router(quiet, crate::Door::Socket), &[]).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert!(!body.contains("\"secrets\""), "{body}");
}

/// Each name of the schema is the name of the secret, written here by hand.
/// Break: rename a name of the schema.
#[test]
fn each_name_of_the_schema_is_the_name_of_its_secret() {
    let names = [
        (
            tadoru_core::NodeSecret::TlsPkcs12Password,
            "tls_pkcs12_password",
        ),
        (
            tadoru_core::NodeSecret::OutboundProxyPassword,
            "outbound_proxy_password",
        ),
    ];
    assert_eq!(
        names.map(|(secret, _)| secret),
        tadoru_core::NodeSecret::ALL
    );
    for (secret, name) in names {
        assert_eq!(secret.name(), name);
        assert_eq!(
            serde_json::to_value(SecretName::from(secret)).unwrap(),
            serde_json::json!(name)
        );
    }
    let health = [
        "tls_pkcs12_password",
        "outbound_proxy_password",
        "oidc_client_secret",
    ];
    let named: Vec<_> = tadoru_core::ServerSecret::all()
        .map(|secret| serde_json::to_value(UnreadableSecret::from(secret)).unwrap())
        .collect();
    assert_eq!(named, health);
}

/// Each word of the schema, from each fault, written here by hand.
/// Break: map two faults to one word.
#[test]
fn each_fault_gives_its_word_in_the_schema() {
    use tadoru_core::SecretFault;
    let words = [
        (SecretFault::Link, "link"),
        (SecretFault::HardLink, "hard_link"),
        (SecretFault::NotAFile, "not_a_file"),
        (SecretFault::WrongOwner, "wrong_owner"),
        (SecretFault::WrongMode, "wrong_mode"),
        (SecretFault::Empty, "empty"),
        (SecretFault::TooLarge, "too_large"),
        (SecretFault::NotUtf8, "not_utf8"),
        (SecretFault::BadCharacter, "bad_character"),
        (SecretFault::Unread, "unread"),
        (SecretFault::DirectoryLink, "directory_link"),
        (
            SecretFault::DirectoryNotADirectory,
            "directory_not_a_directory",
        ),
        (SecretFault::DirectoryWrongOwner, "directory_wrong_owner"),
        (SecretFault::DirectoryWrongMode, "directory_wrong_mode"),
        (SecretFault::DirectoryUnread, "directory_unread"),
        (SecretFault::Unsettled, "unsettled"),
    ];
    for (fault, word) in words {
        assert_eq!(
            serde_json::to_value(SecretHealthReason::from(fault)).unwrap(),
            serde_json::json!(word)
        );
    }
}
