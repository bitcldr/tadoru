//! The `409 zone-kind` of a secondary zone: each route that writes its records, freezes, thaws or
//! checkpoints it, and the convert from it or into it, which answer before anything is submitted.
//! The catalog zones keep their own tests and their words.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::call;

/// The status and the body, as JSON where it reads, of `request`.
async fn json_of(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// A request of the token of the test server, with `headers`.
fn ask(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// A server whose caller is an operator, with the primary `plain-test` and the secondary
/// `copy-test`, which holds no copy.
fn operator() -> Served {
    served_with(Role::Operator, &[("copy-test", PLAIN_META)])
}

/// How many rows the ledger holds.
fn rows(served: &Served) -> usize {
    served.manager.audit(0, 1000).unwrap().len()
}

/// The words of the refusal of a route that changes the records of `copy-test`.
const WORDS: &str = "zone copy-test is a secondary zone, which takes its records from its primaries, \
                     so no route changes them. Change them on its primary";

/// Each route that writes the records of a zone, and the freeze, the thaw and the checkpoint,
/// answer `409 zone-kind` for a secondary, with or without a copy, with the setting `kind`, or the
/// rule `kind` on the two routes that answer a problem of records, and the words by literal.
/// Control: the same request on the primary `plain-test` does not meet that refusal. Break: the
/// secondary left out of the check of the kind.
#[tokio::test]
async fn each_write_of_records_of_a_secondary_is_409_zone_kind() {
    let routes: [(&str, &str, &str, &str); 6] = [
        (
            "POST",
            "records",
            "application/json",
            r#"{"add": ["x.@. 300 IN TXT \"a\""]}"#,
        ),
        (
            "POST",
            "records/import",
            "text/plain",
            "x.@. 300 IN TXT \"a\"\n",
        ),
        ("PUT", "import", "text/plain", ""),
        ("POST", "freeze", "", ""),
        ("POST", "thaw", "", ""),
        ("POST", "checkpoint", "", ""),
    ];
    let served = operator();
    let router = served.router();
    for loaded in [false, true] {
        if loaded {
            served.load(5, "");
        }
        for (zone, apex) in [("copy-test", "copy.test"), ("plain-test", "plain.test")] {
            for (method, route, content_type, body) in routes {
                let body = match route {
                    "import" => format!(
                        "$ORIGIN {apex}.\n$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n\
                         @ IN NS ns\nns IN A 192.0.2.1\n"
                    ),
                    _ => body.replace('@', apex),
                };
                let key = format!("{zone}-{}-{loaded}", route.replace('/', "-"));
                let mut headers = vec![("idempotency-key", key.as_str())];
                if !content_type.is_empty() {
                    headers.push(("content-type", content_type));
                }
                let path = format!("/api/zones/{zone}/{route}");
                let (status, answer) = json_of(&router, ask(method, &path, &headers, &body)).await;
                let refused = answer["type"] == "/problems/zone-kind";
                if zone == "plain-test" {
                    assert!(!refused, "{route}: {answer}");
                    continue;
                }
                assert_eq!(status, StatusCode::CONFLICT, "{route} {loaded}: {answer}");
                assert!(refused, "{route}: {answer}");
                assert_eq!(answer["title"], super::TITLE, "{route}");
                assert_eq!(answer["detail"], WORDS, "{route}");
                let field = match route {
                    "records" | "records/import" => "rule",
                    _ => "setting",
                };
                assert_eq!(answer[field], "kind", "{route}: {answer}");
            }
        }
    }
}

/// A key that stored the `422` of the applier for a change or an import of the records of a
/// secondary keeps it, and a new key meets the `409 zone-kind` of the route. The view hides the
/// secondary for the first write, as a hand edit that makes a zone a secondary after the view
/// does. Break: the check of the kind before the settled lookup of the key, in either route, which
/// answers the repeat 409.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_key_that_stored_the_422_keeps_it() {
    let served = operator();
    served.load(5, "");
    let router = served.router();
    let view = served.manager.zones().zone_view().unwrap();
    let mut hidden = (*view.snapshot).clone();
    hidden.secondaries = Arc::default();
    let publish = |snapshot: Arc<config::Snapshot>| {
        config::publish_view_for_tests(
            &served.manager,
            config::command::view::ZoneView::for_tests(
                snapshot,
                Ok(view.zones().unwrap().clone()),
                Some(&view),
            ),
        );
    };
    let hidden = Arc::new(hidden);
    for (route, content_type, body) in [
        (
            "records",
            "application/json",
            r#"{"add": ["x.copy.test. 300 IN TXT \"a\""]}"#,
        ),
        (
            "records/import",
            "text/plain",
            "x.copy.test. 300 IN TXT \"a\"\n",
        ),
    ] {
        let path = format!("/api/zones/copy-test/{route}");
        let write = |key: &str| {
            let headers = [("idempotency-key", key), ("content-type", content_type)];
            ask("POST", &path, &headers, body)
        };
        let planted = format!("planted-{}", route.replace('/', "-"));
        publish(Arc::clone(&hidden));
        let (status, stored) = json_of(&router, write(&planted)).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{route}: {stored}"
        );
        assert_eq!(stored["rule"], "kind", "{route}: {stored}");
        assert!(
            stored["detail"]
                .as_str()
                .unwrap()
                .contains("is a secondary zone, whose records come from its primaries alone"),
            "{route}: {stored}"
        );
        publish(Arc::clone(&view.snapshot));
        let (status, again) = json_of(&router, write(&planted)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{route}: {again}");
        assert_eq!(again["detail"], stored["detail"], "{route}: {again}");
        let fresh = format!("fresh-{}", route.replace('/', "-"));
        let (status, answer) = json_of(&router, write(&fresh)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-kind", "{route}: {answer}");
        assert_eq!(answer["detail"], WORDS, "{route}: {answer}");
    }
}

/// A refresh of a secondary reaches the refresh task of the secondaries, with or without a copy.
/// Control: the primary `plain-test` keeps its words. Break: refuse the secondary as `409
/// zone-kind`.
#[tokio::test]
async fn a_refresh_of_a_secondary_reaches_its_task() {
    let mut served = operator();
    let router = served.router();
    for loaded in [false, true] {
        if loaded {
            served.load(5, "");
        }
        let path = "/api/zones/copy-test/refresh";
        let ask = json_of(&router, ask("POST", path, &[], ""));
        let answer = async {
            let asked = tokio::time::timeout(Duration::from_secs(10), served.copy_asks.recv())
                .await
                .expect("the ask reached the task within 10 seconds")
                .unwrap();
            assert_eq!((asked.zone.as_str(), asked.full), ("copy-test", false));
            assert!((asked.reply)(zone::RefreshAsked::Waiting));
        };
        let ((status, answer), ()) = tokio::join!(ask, answer);
        assert_eq!(status, StatusCode::ACCEPTED, "{loaded}: {answer}");
        assert_eq!(answer["queued"], true, "{answer}");
    }
    let path = "/api/zones/plain-test/refresh";
    let (status, answer) = json_of(&router, ask("POST", path, &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        answer["detail"],
        "plain-test is a primary zone, which holds its own records, so it has nothing to refresh",
        "{answer}"
    );
}

/// The words of a convert of the secondary `copy-test`.
const FROM_WORDS: &str = "zone copy-test is a secondary zone, and this build converts no secondary \
                          zone yet. Delete it and make it again as the kind you want";

/// The words of a convert into a secondary zone.
const INTO_WORDS: &str = "this build converts no zone into a secondary zone yet. Make the \
                          secondary with POST /api/zones";

/// A convert from a secondary, or into one, is `409 zone-kind` with the setting `kind`, on the
/// convert and on its check, with a key of another kind in the body too. Control: a convert of
/// the primary into a stub still checks. Break: the check of the target after the keys, which
/// names `name_server`.
#[tokio::test]
async fn a_convert_from_or_to_a_secondary_is_409_zone_kind() {
    let served = operator();
    let router = served.router();
    let json = [("content-type", "application/json")];
    for route in ["convert", "convert/check"] {
        for (zone, body, words) in [
            (
                "copy-test",
                json!({"kind": "stub", "primaries": ["192.0.2.9"]}),
                FROM_WORDS,
            ),
            (
                "plain-test",
                json!({"kind": "secondary", "primaries": ["192.0.2.9"]}),
                INTO_WORDS,
            ),
            (
                "plain-test",
                json!({"kind": "secondary", "name_server": "ns.plain.test"}),
                INTO_WORDS,
            ),
        ] {
            let path = format!("/api/zones/{zone}/{route}");
            let (status, answer) =
                json_of(&router, ask("POST", &path, &json, &body.to_string())).await;
            assert_eq!(status, StatusCode::CONFLICT, "{path} {body}: {answer}");
            assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
            assert_eq!(answer["setting"], "kind", "{answer}");
            assert_eq!(answer["detail"], words, "{path} {body}");
        }
    }
    let stub = json!({"kind": "stub", "primaries": ["192.0.2.9"]}).to_string();
    let (status, answer) = json_of(
        &router,
        ask("POST", "/api/zones/plain-test/convert/check", &json, &stub),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// Where the record of the running revision does not read, a convert into a secondary is still
/// `409 zone-kind` on both routes, and not the refusal of the record, which a convert into a stub
/// meets. With a key the convert records it, so the same key again is `already-refused` with the
/// same words. A caller with no credential is a 401, and a viewer a 403. Break: the check of the
/// target in the plan, after the read of the record.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_convert_to_a_secondary_is_409_before_the_files_are_read() {
    let served = operator();
    let router = served.router();
    crate::zone_convert::tests::damage_the_running_record(&served.manager, "NULL");
    let json = [("content-type", "application/json")];
    let secondary = json!({"kind": "secondary", "primaries": ["192.0.2.9"]}).to_string();
    let stub = json!({"kind": "stub", "primaries": ["192.0.2.9"]}).to_string();
    for route in ["convert", "convert/check"] {
        let path = format!("/api/zones/plain-test/{route}");
        let (status, answer) = json_of(&router, ask("POST", &path, &json, &secondary)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {answer}");
        assert_eq!(answer["detail"], INTO_WORDS, "{path}");
        let (status, answer) = json_of(&router, ask("POST", &path, &json, &stub)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
    }
    let keyed = [
        ("content-type", "application/json"),
        ("idempotency-key", "into-secondary"),
    ];
    let path = "/api/zones/plain-test/convert";
    let (status, first) = json_of(&router, ask("POST", path, &keyed, &secondary)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    assert_eq!(first["type"], "/problems/zone-kind", "{first}");
    let (status, again) = json_of(&router, ask("POST", path, &keyed, &secondary)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert_eq!(again["detail"], first["detail"], "{again}");

    let bare = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(secondary.clone()))
        .unwrap();
    let (status, answer) = json_of(&router, bare).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    let viewer = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let (status, answer) = json_of(&viewer.router(), ask("POST", path, &json, &secondary)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

/// A keyed check of a convert of a secondary that is refused records nothing, so the key is not
/// spent: the convert with the same key then gets the `409 zone-kind` itself and records it, and
/// its repeat is `already-refused`. Break: a check that records its refusal under the key, which
/// makes the convert answer `already-refused` at once.
#[tokio::test]
async fn a_refused_keyed_check_leaves_no_ledger_entry() {
    let served = operator();
    let router = served.router();
    let keyed = [
        ("content-type", "application/json"),
        ("idempotency-key", "checked-kind"),
    ];
    let body = json!({"kind": "stub", "primaries": ["192.0.2.9"]}).to_string();
    let before = rows(&served);
    let (status, checked) = json_of(
        &router,
        ask("POST", "/api/zones/copy-test/convert/check", &keyed, &body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{checked}");
    assert_eq!(checked["type"], "/problems/zone-kind", "{checked}");
    assert_eq!(rows(&served), before, "the check records no row");
    let path = "/api/zones/copy-test/convert";
    let (status, saved) = json_of(&router, ask("POST", path, &keyed, &body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{saved}");
    assert_eq!(saved["type"], "/problems/zone-kind", "{saved}");
    assert_eq!(saved["detail"], FROM_WORDS, "{saved}");
    assert_eq!(rows(&served), before + 1, "the convert records its refusal");
    let (status, again) = json_of(&router, ask("POST", path, &keyed, &body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
}
