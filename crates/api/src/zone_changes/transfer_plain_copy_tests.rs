//! The warning of a secondary that takes its copy over TLS or QUIC and whose rules take plain TCP,
//! `transfer_plain_copy`, in the answers of a save and of a check, as each serializes it.

use axum::http::StatusCode;
use serde_json::json;
use tadoru_core::Role;

use super::tests::{patch, post, send};
use crate::zones::tests::{call, four_zones_as};

/// The warnings of `answer` of the code `transfer_plain_copy`.
fn plain_copies(answer: &serde_json::Value) -> Vec<serde_json::Value> {
    answer["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings: {answer}"))
        .iter()
        .filter(|warning| warning["code"] == "transfer_plain_copy")
        .cloned()
        .collect()
}

/// The warning of `id` at `file`.
fn plain_copy(id: &str, file: &str) -> serde_json::Value {
    json!({
        "file": file,
        "code": "transfer_plain_copy",
        "detail": format!(
            "zone {id} is configured to take its copy over TLS or QUIC, and its transfer rules \
             allow plain TCP"
        ),
    })
}

/// A secondary over TLS whose save names a plain rule answers the warning at its `zone.toml`, and a
/// rule over TLS alone answers none. A check of `server.toml` whose `[zones]` names a plain rule
/// answers it at `server.toml` once the zone takes `[zones]`. Break: the code left out of the list
/// of a revision.
#[tokio::test]
async fn a_save_and_a_check_answer_the_warning_of_a_plain_copy() {
    let (_dir, router, _manager) = four_zones_as(Role::Admin);
    let body = json!({
        "id": "copy-test",
        "name": "copy.test",
        "kind": "secondary",
        "primaries": ["tls://ns1.copy.test (192.0.2.53)"],
    });
    let (status, _, answer) = call(&router, post(&body.to_string(), &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let plain = json!({"transfer.allow": [{"from": ["198.51.100.0/24"]}]}).to_string();
    let (status, _, answer) = call(&router, patch("copy-test", &plain, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        plain_copies(&answer),
        [plain_copy("copy-test", "zones/copy-test/zone.toml")],
        "{answer}"
    );
    let encrypted = json!({"transfer.allow": [
        {"from": ["198.51.100.0/24"], "key": ["xfr.example.com"], "encrypted": true}
    ]})
    .to_string();
    let (status, _, answer) = call(&router, patch("copy-test", &encrypted, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert!(plain_copies(&answer).is_empty(), "{answer}");
    let none = json!({"transfer.allow": null}).to_string();
    let (status, _, answer) = call(&router, patch("copy-test", &none, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                [[zones.transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n";
    let (status, _, answer) = call(
        &router,
        send(
            "POST",
            "/api/server/check",
            &[("content-type", "text/plain; charset=utf-8")],
            text,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        plain_copies(&answer),
        [plain_copy("copy-test", "server.toml")],
        "{answer}"
    );
}
