//! `PATCH /api/zones/{id}` and `POST /api/zones/{id}/check` of a change that weakens how a
//! secondary asks its primaries, with real headers: the `428` with no strong tag, which leaves no
//! row and no number of a revision, the same key taken with the tag of a read, and the repeat of
//! that key, which gets its first answer though a fresh request would be refused again.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{patch, send};
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// A pin of the tests, in padded standard base64 of 32 octets.
fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

/// A server whose caller is an operator, with the secondary `corp` over TLS checked by a pin.
fn pinned() -> Served {
    let meta = format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\"]\n",
        pin(1)
    );
    served_with(Role::Operator, &[("corp", meta.as_str())])
}

/// The rows of the ledger and the running revision.
fn ledger(served: &Served) -> (usize, u64) {
    let rows = served
        .manager
        .audit(UnixSeconds::new(0), 10_000)
        .unwrap()
        .len();
    let current = served.manager.generations().current().unwrap().unwrap();
    (rows, current.value())
}

/// The `ETag` of a read of the zone.
async fn read_tag(router: &axum::Router) -> String {
    let (status, tag, body) = call(router, get("/api/zones/corp")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tag.expect("an ETag")
}

/// The status and the body as JSON.
async fn answer(
    router: &axum::Router,
    request: axum::http::Request<axum::body::Body>,
) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// The check of the zone, with `headers`.
fn check(body: &str, headers: &[(&str, &str)]) -> axum::http::Request<axum::body::Body> {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(headers);
    send("POST", "/api/zones/corp/check", &all, body)
}

/// The two weaker bodies: TLS to plain DNS, and pins to the chain.
fn weaker_bodies() -> [(&'static str, String); 2] {
    [
        (
            "plain",
            json!({"primaries": ["192.0.2.53"], "primary_pins": null}).to_string(),
        ),
        ("chain", json!({"primary_pins": null}).to_string()),
    ]
}

/// Each weaker body with one key: no `If-Match`, then a weak tag, each `428`
/// `channel-downgrade` in the check and the `PATCH`, in the fixed words of a body that names
/// `primary_pins`, with no row and no revision. Then the tag of
/// a read with the same key is `200` at the next revision. Once the pins are back, a fresh key with
/// no tag is `428` again, and the first key, sent again as it was taken, gets its first answer.
/// Breaks: the refusal mapped to `409`; the gate after the record; the gate before the read of a
/// repeat.
#[tokio::test]
async fn a_weaker_patch_needs_the_tag_of_a_read_and_keeps_no_refusal() {
    for (name, body) in weaker_bodies() {
        let served = pinned();
        let router = served.router();
        let tag = read_tag(&router).await;
        let weak = format!("W/{tag}");
        let key = format!("weaken-{name}");
        let before = ledger(&served);
        for headers in [
            vec![("idempotency-key", key.as_str())],
            vec![
                ("idempotency-key", key.as_str()),
                ("if-match", weak.as_str()),
            ],
        ] {
            let (status, problem) = answer(&router, check(&body, &headers)).await;
            assert_eq!(
                status,
                StatusCode::PRECONDITION_REQUIRED,
                "{name}: {problem}"
            );
            assert_eq!(problem["type"], "/problems/channel-downgrade", "{problem}");
            let (status, problem) = answer(&router, patch("corp", &body, &headers)).await;
            assert_eq!(
                status,
                StatusCode::PRECONDITION_REQUIRED,
                "{name}: {problem}"
            );
            assert_eq!(problem["type"], "/problems/channel-downgrade", "{problem}");
            // The body names `primary_pins`, so the words are fixed, with the type of the refusal.
            assert_eq!(problem["detail"], crate::pin_shape::RAW_WORDS, "{problem}");
            assert_eq!(ledger(&served), before, "{name}: a row or a revision");
        }
        let taken = [
            ("idempotency-key", key.as_str()),
            ("if-match", tag.as_str()),
        ];
        let (status, checked) = answer(&router, check(&body, &taken)).await;
        assert_eq!(status, StatusCode::OK, "{name}: {checked}");
        let (status, applied) = answer(&router, patch("corp", &body, &taken)).await;
        assert_eq!(status, StatusCode::OK, "{name}: {applied}");
        assert_eq!(applied["revision"], before.1 + 1, "{name}: {applied}");
        let pins = json!({
            "primaries": ["tls://192.0.2.53"],
            "primary_pins": [pin(1)],
        })
        .to_string();
        let (status, back) = answer(&router, patch("corp", &pins, &[])).await;
        assert_eq!(status, StatusCode::OK, "{name}: {back}");
        let fresh = [("idempotency-key", "fresh")];
        let (status, problem) = answer(&router, patch("corp", &body, &fresh)).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_REQUIRED,
            "{name}: {problem}"
        );
        // The repeat, as it was taken and with the key alone, which the gate alone would refuse.
        let keyed = [("idempotency-key", key.as_str())];
        for headers in [&taken[..], &keyed[..]] {
            let (status, again) = answer(&router, patch("corp", &body, headers)).await;
            assert_eq!(status, StatusCode::OK, "{name}: {again}");
            assert_eq!(again["revision"], applied["revision"], "{name}: {again}");
            assert_eq!(again["command"], applied["command"], "{name}: {again}");
        }
    }
}

/// With no key, the `PATCH` and the check of a weaker body answer `428` too, and record nothing,
/// and the tag of a read takes it. A body that keeps the strength needs no tag. Break: the gate in
/// the path with a key alone.
#[tokio::test]
async fn a_weaker_patch_with_no_key_needs_the_tag_too() {
    let served = pinned();
    let router = served.router();
    let (_, body) = weaker_bodies()[1].clone();
    let before = ledger(&served);
    let (status, problem) = answer(&router, check(&body, &[])).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{problem}");
    let (status, problem) = answer(&router, patch("corp", &body, &[])).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{problem}");
    assert_eq!(ledger(&served), before);
    let same = json!({"min_refresh": 600}).to_string();
    let (status, kept) = answer(&router, patch("corp", &same, &[])).await;
    assert_eq!(status, StatusCode::OK, "{kept}");
    let tag = read_tag(&router).await;
    let (status, applied) = answer(&router, patch("corp", &body, &[("if-match", &tag)])).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
}
