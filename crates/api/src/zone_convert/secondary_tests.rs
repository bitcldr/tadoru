//! A convert with a secondary through both routes: each pair, the `409 zone-unloaded` of a
//! secondary with no copy, the `422 same-kind` of a secondary to a secondary, the keys of a primary
//! on a promotion, `zonemd`, the roles, and the `409 zone-kind` of each kind that takes no convert,
//! which the old `zone.toml` of the record names before any refusal of a secondary.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// The text that the read of the old `zone.toml` of a convert gives for an id, in place of the
/// record: a kind that no revision of a test can hold, such as a secondary catalog or the local
/// root, which this crate cannot turn on.
static PLANTED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// The text planted for zone `id`, if any.
pub(crate) fn planted(id: &zone::ZoneId) -> Option<String> {
    PLANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(id.as_str())
        .cloned()
}

/// Plant `text` as the old `zone.toml` of zone `id` for every convert after this.
fn plant(id: &str, text: &str) {
    PLANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id.to_owned(), text.to_owned());
}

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

/// `POST /api/zones/{zone}/{route}` with `body`, by the token of the test server, with the key
/// `key` where one is named.
async fn post(
    router: &axum::Router,
    zone: &str,
    route: &str,
    body: &Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/{route}"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    json_of(router, request.body(Body::from(body.to_string())).unwrap()).await
}

/// The row of zone `id` in `GET /api/zones`.
async fn row_of(router: &axum::Router, id: &str) -> Value {
    let request = Request::builder()
        .uri("/api/zones")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, list) = json_of(router, request).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    list.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

/// A server whose caller is an operator, with the primary `plain-test` and the secondary
/// `copy-test`, which holds no copy.
fn operator() -> Served {
    served_with(Role::Operator, &[("copy-test", PLAIN_META)])
}

/// The `zone.toml` of a secondary `id` at the apex `{label}.test` with no copy, for a seam test.
fn secondary_meta(label: &str) -> String {
    format!("name = \"{label}.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n")
}

/// Each pair with a secondary converts through the route with its lists: the primary to a
/// secondary, which serves `unloaded`; the secondary to a learned and to a static stub; and a
/// secondary with a copy to a primary, at the serial of its copy. Break: the old refusal of a
/// secondary kept in the route.
#[tokio::test]
async fn each_pair_with_a_secondary_converts_through_the_route() {
    let served = operator();
    let router = served.router();
    let to_secondary = json!({"kind": "secondary", "primaries": ["192.0.2.53"]});
    let (status, answer) = post(&router, "plain-test", "convert", &to_secondary, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["zone"], "plain-test", "{answer}");
    assert_eq!(answer["carried"], json!([]), "{answer}");
    assert_eq!(answer["dropped"], json!([]), "{answer}");
    let row = row_of(&router, "plain-test").await;
    assert_eq!(row["kind"], "secondary", "{row}");
    assert_eq!(row["serving"], "unloaded", "{row}");

    let served = operator();
    let router = served.router();
    let learned = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    let (status, answer) = post(&router, "copy-test", "convert", &learned, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["carried"], json!(["primaries"]), "{answer}");
    assert_eq!(row_of(&router, "copy-test").await["kind"], "stub");

    let served = operator();
    let router = served.router();
    let servers =
        json!({"kind": "stub", "servers": [{"name": "ns.copy.test", "addresses": ["192.0.2.9"]}]});
    let (status, answer) = post(&router, "copy-test", "convert", &servers, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["dropped"], json!(["primaries"]), "{answer}");

    let served = operator();
    let router = served.router();
    served.load(7, "www.copy.test. 300 IN A 192.0.2.80\n");
    let (status, answer) = post(
        &router,
        "copy-test",
        "convert",
        &json!({"kind": "primary"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["dropped"], json!(["primaries"]), "{answer}");
    let row = row_of(&router, "copy-test").await;
    assert_eq!(row["kind"], "primary", "{row}");
    assert_eq!(row["serial"], 7, "{row}");
}

/// A secondary that holds no copy, converted to a primary, is `409 zone-unloaded` on the convert
/// and on its check, with no setting and no file; with a key the convert records it, and the same
/// key again is `already-refused`. Break: the check of a copy taken out of the route, so the
/// applier answers: the same type, with the file of the zone, which this tells apart.
#[tokio::test]
async fn a_secondary_with_no_copy_is_409_zone_unloaded() {
    let served = operator();
    let router = served.router();
    let body = json!({"kind": "primary"});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "copy-test", route, &body, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-unloaded", "{answer}");
        assert!(answer.get("setting").is_none_or(Value::is_null), "{answer}");
        assert!(answer.get("file").is_none_or(Value::is_null), "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("holds no copy yet"),
            "{answer}"
        );
    }
    let (status, first) = post(&router, "copy-test", "convert", &body, Some("unloaded")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    let (status, again) = post(&router, "copy-test", "convert", &body, Some("unloaded")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
}

/// A secondary converted to a secondary is `422 same-kind` with the setting `kind` on both routes,
/// with words that name the `PATCH` of its primaries. Break: the check of the same kind taken out
/// of the route, so the applier answers, with the file of the zone, which this tells apart.
#[tokio::test]
async fn a_secondary_to_a_secondary_is_422_same_kind() {
    let served = operator();
    let router = served.router();
    let body = json!({"kind": "secondary", "primaries": ["192.0.2.54"]});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "copy-test", route, &body, None).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{route}: {answer}"
        );
        assert_eq!(answer["type"], "/problems/same-kind", "{answer}");
        assert_eq!(answer["setting"], "kind", "{answer}");
        assert!(answer.get("file").is_none_or(Value::is_null), "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("PATCH /api/zones/copy-test"),
            "{answer}"
        );
    }
}

/// A promotion takes no `name_server` and no `addresses`: each is `422 invalid-zone` with that key
/// in `setting`, as the records come from the copy. Break: the keys let through, which converts.
#[tokio::test]
async fn a_promotion_takes_no_name_server_and_no_addresses() {
    let served = operator();
    let router = served.router();
    served.load(7, "");
    for (key, body) in [
        (
            "name_server",
            json!({"kind": "primary", "name_server": "ns.copy.test"}),
        ),
        (
            "addresses",
            json!({"kind": "primary", "addresses": ["192.0.2.1"]}),
        ),
    ] {
        for route in ["convert", "convert/check"] {
            let (status, answer) = post(&router, "copy-test", route, &body, None).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
            assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
            assert_eq!(answer["setting"], key, "{answer}");
        }
    }
}

/// A primary made a secondary carries no `zonemd`: the read of the zone names `null`, so it takes
/// `zones.zonemd`. A secondary that writes `zonemd` made a static stub names it in `dropped`.
/// Breaks: `zonemd` taken over to the stub, which the revision refuses; and a `zonemd` written into
/// the new secondary.
#[tokio::test]
async fn the_zonemd_of_a_convert_through_the_route() {
    let served = served_with(
        Role::Operator,
        &[(
            "zm-test",
            "name = \"zm.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\nzonemd = \"require\"\n",
        )],
    );
    let router = served.router();
    let to_secondary = json!({"kind": "secondary", "primaries": ["192.0.2.53"]});
    let (status, answer) = post(&router, "plain-test", "convert", &to_secondary, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(
        !answer["carried"].to_string().contains("zonemd"),
        "{answer}"
    );
    let request = Request::builder()
        .uri("/api/zones/plain-test")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, read) = json_of(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let secondary = read["secondary"].as_object().expect("a secondary");
    assert_eq!(secondary.get("zonemd"), Some(&Value::Null), "{read}");
    let servers =
        json!({"kind": "stub", "servers": [{"name": "ns.zm.test", "addresses": ["192.0.2.9"]}]});
    let (status, answer) = post(&router, "zm-test", "convert", &servers, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["dropped"],
        json!(["primaries", "zonemd"]),
        "{answer}"
    );
}

/// A viewer is refused a convert with a secondary with a 403, and the socket proves an operator
/// with no credential, so the same convert into a secondary is a 200 there. Break: the route open
/// to a reader.
#[tokio::test]
async fn a_viewer_is_refused_a_convert_with_a_secondary() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let router = served.router();
    for (zone, body) in [
        (
            "plain-test",
            json!({"kind": "secondary", "primaries": ["192.0.2.53"]}),
        ),
        (
            "copy-test",
            json!({"kind": "stub", "primaries": ["192.0.2.9"]}),
        ),
    ] {
        let (status, answer) = post(&router, zone, "convert", &body, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    }
    let mut socket = Request::builder()
        .method("POST")
        .uri("/api/zones/plain-test/convert")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"kind": "secondary", "primaries": ["192.0.2.53"]}).to_string(),
        ))
        .unwrap();
    socket.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, answer) = json_of(&router, socket).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(row_of(&router, "plain-test").await["kind"], "secondary");
}

/// A secondary catalog and a member of a secondary catalog, which the old `zone.toml` of the record
/// names, are `409 zone-kind` with the setting `kind` on both routes, before the `422 same-kind` of
/// a body of a secondary and the `409 zone-unloaded` of a promotion, which a secondary with no copy
/// would get. Break: the kind of the record judged after the checks of the plan, so the answers are
/// `same-kind` and `zone-unloaded`.
#[tokio::test]
async fn a_kind_with_no_pair_is_409_zone_kind_before_same_kind_and_zone_unloaded() {
    let served = served_with(
        Role::Operator,
        &[
            ("seam-cat-test", &secondary_meta("seamcat")),
            ("seam-member-test", &secondary_meta("seammember")),
        ],
    );
    plant(
        "seam-cat-test",
        "name = \"seamcat.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.53\"]\n",
    );
    plant(
        "seam-member-test",
        &format!(
            "{}member_of = \"seam-cat-test\"\n",
            secondary_meta("seammember")
        ),
    );
    let router = served.router();
    for (zone, words) in [
        ("seam-cat-test", "a zone of the kind \"secondary_catalog\""),
        (
            "seam-member-test",
            "a member of the secondary catalog seam-cat-test",
        ),
    ] {
        for body in [
            json!({"kind": "secondary", "primaries": ["192.0.2.54"]}),
            json!({"kind": "primary"}),
        ] {
            for route in ["convert", "convert/check"] {
                let (status, answer) = post(&router, zone, route, &body, None).await;
                assert_eq!(
                    status,
                    StatusCode::CONFLICT,
                    "{zone} {route} {body}: {answer}"
                );
                assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
                assert_eq!(answer["setting"], "kind", "{answer}");
                assert!(
                    answer["detail"].as_str().unwrap().contains(words),
                    "{answer}"
                );
            }
        }
    }
}

/// A primary that a catalog zone of this server lists by `catalog` is `409 zone-kind` when it is
/// converted to a secondary, on both routes, naming the key; so is a primary that holds each of the
/// other three keys, by the seam. The control: the same member converts to a stub. Break: the
/// check of the four keys taken out, which converts the member and drops the keys.
#[tokio::test]
async fn a_member_of_a_produced_catalog_is_409_zone_kind_through_the_route() {
    let served = served_with(
        Role::Operator,
        &[
            ("cat-test", "name = \"cat.test\"\nkind = \"catalog\"\n"),
            ("seam-groups-test", &secondary_meta("seamgroups")),
            ("seam-leaving-test", &secondary_meta("seamleaving")),
            ("seam-epoch-test", &secondary_meta("seamepoch")),
        ],
    );
    served
        .manager
        .submit(
            config::Command {
                id: config::CommandId::new("member").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: "zones/plain-test/zone.toml".into(),
                    content: String::from(
                        "name = \"plain.test\"\nkind = \"primary\"\ncatalog = \"cat-test\"\n",
                    ),
                },
            },
            i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
            .unwrap(),
        )
        .unwrap();
    for (id, label, line) in [
        (
            "seam-groups-test",
            "seamgroups",
            "catalog_groups = [\"red\"]",
        ),
        (
            "seam-leaving-test",
            "seamleaving",
            "catalog_leaving = \"old-cat\"",
        ),
        ("seam-epoch-test", "seamepoch", "catalog_epoch = 2"),
    ] {
        plant(id, &format!("name = \"{label}.test\"\n{line}\n"));
    }
    let router = served.router();
    let body = json!({"kind": "secondary", "primaries": ["192.0.2.53"]});
    for (zone, key) in [
        ("plain-test", "catalog"),
        ("seam-groups-test", "catalog_groups"),
        ("seam-leaving-test", "catalog_leaving"),
        ("seam-epoch-test", "catalog_epoch"),
    ] {
        for route in ["convert", "convert/check"] {
            let (status, answer) = post(&router, zone, route, &body, None).await;
            assert_eq!(status, StatusCode::CONFLICT, "{zone} {route}: {answer}");
            assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
            assert!(
                answer["detail"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("holds {key}, ")),
                "{answer}"
            );
        }
    }
    let stub = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    let (status, answer) = post(&router, "plain-test", "convert/check", &stub, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The local root, which the set keeps outside the zones of the view, is `409 zone-kind` and not
/// the `404` of no zone, on both routes, as the old `zone.toml` of the record names it. The
/// control: an id that no record names is a 404. Break: the 404 answered before the record is
/// read.
#[tokio::test]
async fn a_local_root_is_409_zone_kind_and_not_404() {
    let served = operator();
    plant("seam-root-test", "name = \".\"\nkind = \"local_root\"\n");
    let router = served.router();
    let body = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "seam-root-test", route, &body, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
        assert_eq!(answer["setting"], "kind", "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("the local root"),
            "{answer}"
        );
        let (status, answer) = post(&router, "absent-test", route, &body, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{route}: {answer}");
    }
}
