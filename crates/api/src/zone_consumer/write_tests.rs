//! A secondary catalog zone and its members in the writes: `POST /api/zones` of one and of the keys
//! that only its sync writes, `PATCH` of those keys, `DELETE` of a member and of a catalog with its
//! members while other writers move the members, the routes of the records, and the convert.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::UnixSeconds;
use tadoru_core::{ChangeOrigin, Role};

use super::read_tests::{CATALOG, member};
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// A request of `method` at `path` with the JSON `body` and the credential of the role of the
/// server.
fn send(method: &str, path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn json_of(served: &Served, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(&served.router(), request).await;
    (
        status,
        serde_json::from_str(&body).unwrap_or(Value::String(body)),
    )
}

/// The second secondary catalog zone `other`, of `partner2.example`.
const OTHER: &str = "name = \"other.partner2.example\"\nkind = \"secondary_catalog\"\n\
                     primaries = [\"192.0.2.54\"]\nmember_names = [\"partner.example\", \
                     \"partner2.example\"]\n";

/// A server of an operator with the catalogs `catalog` and `other`, the members `shop-a` and
/// `shop-b` of `catalog`, the member `shop-y` of `other`, and the produced catalog `cat`, which
/// lists `shop-a` and the primary `plain-test`.
fn operator() -> Served {
    served_with(
        Role::Operator,
        &[
            ("catalog", CATALOG),
            ("other", OTHER),
            ("cat", "name = \"cat.invalid\"\nkind = \"catalog\"\n"),
            (
                "shop-a",
                &member("a.partner.example", "aaaaaaaa", "catalog = \"cat\"\n"),
            ),
            ("shop-b", &member("b.partner.example", "bbbbbbbb", "")),
            (
                "shop-y",
                &member("y.partner2.example", "yyyyyyyy", "")
                    .replace("member_of = \"catalog\"", "member_of = \"other\""),
            ),
        ],
    )
}

/// The `zone.toml` of zone `id`, where it is there.
fn meta_of(served: &Served, id: &str) -> Option<String> {
    let path = served
        .manager
        .roots()
        .config
        .path
        .join("zones")
        .join(id)
        .join("zone.toml");
    std::fs::read_to_string(path).ok()
}

/// `member_of`, `member_label` and `member_groups` in `POST`, each as a value and as `null`, on a
/// primary and on a secondary catalog zone, are `422 invalid-zone` with the key in `setting`, and
/// nothing is made. Break: a key sent as `null` read as a key left out.
#[tokio::test]
async fn post_refuses_the_keys_of_the_sync_also_as_null() {
    let served = operator();
    for key in ["member_of", "member_label", "member_groups"] {
        for value in [json!("catalog"), Value::Null] {
            for kind in [
                json!({"kind": "primary"}),
                json!({"kind": "secondary_catalog", "primaries": ["192.0.2.53"], "member_names": ["x.example"]}),
            ] {
                let mut body = json!({"id": "made", "name": "made.example"});
                body.as_object_mut()
                    .unwrap()
                    .extend(kind.as_object().unwrap().clone());
                body[key] = value.clone();
                let (status, answer) =
                    json_of(&served, send("POST", "/api/zones", &body.to_string())).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
                assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
                assert_eq!(answer["setting"], key, "{answer}");
                assert!(meta_of(&served, "made").is_none());
            }
        }
    }
}

/// `member_names` and `max_members`, as a value and as `null`, on a primary, a stub, a catalog
/// zone and a secondary are refused with the key in `setting`. Break: the check of the two keys
/// skipped for a secondary.
#[tokio::test]
async fn post_refuses_the_keys_of_a_secondary_catalog_on_another_kind() {
    let served = operator();
    let kinds = [
        json!({"kind": "primary"}),
        json!({"kind": "stub", "primaries": ["192.0.2.53"]}),
        json!({"kind": "catalog"}),
        json!({"kind": "secondary", "primaries": ["192.0.2.53"]}),
    ];
    for kind in kinds {
        for (key, value) in [
            ("member_names", json!(["x.example"])),
            ("member_names", Value::Null),
            ("max_members", json!(20)),
            ("max_members", Value::Null),
        ] {
            let mut body = json!({"id": "made", "name": "made.example"});
            body.as_object_mut()
                .unwrap()
                .extend(kind.as_object().unwrap().clone());
            body[key] = value;
            let (status, answer) =
                json_of(&served, send("POST", "/api/zones", &body.to_string())).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert_eq!(answer["setting"], key, "{body}: {answer}");
        }
    }
}

/// Each body of a secondary catalog zone that makes no zone is refused with its key, and the
/// applier refuses the bounds that it judges. Break: `member_names: []` let through.
#[tokio::test]
async fn post_refuses_a_secondary_catalog_that_is_not_whole() {
    let served = operator();
    let base = || {
        json!({"id": "made", "name": "made.example", "kind": "secondary_catalog",
                         "primaries": ["192.0.2.53"], "member_names": ["x.example"]})
    };
    let nine: Vec<String> = (1..=9).map(|at| format!("192.0.2.{at}")).collect();
    let many: Vec<String> = (0..65).map(|at| format!("m{at}.example")).collect();
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        ("member_names", Value::Null, "member_names", "invalid-zone"),
        ("member_names", json!([]), "member_names", "invalid-zone"),
        ("max_members", Value::Null, "max_members", "invalid-zone"),
        ("primaries", json!([]), "primaries", "invalid-zone"),
        ("primaries", json!(nine), "primaries", "invalid-zone"),
        ("serial", json!("date"), "serial", "invalid-zone"),
        (
            "member_names",
            json!(many),
            "member_names",
            "invalid-configuration",
        ),
        (
            "max_members",
            json!(201),
            "max_members",
            "invalid-configuration",
        ),
    ];
    for (key, value, setting, kind) in cases {
        let mut body = base();
        body[key] = value;
        let (status, answer) =
            json_of(&served, send("POST", "/api/zones", &body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
        assert_eq!(
            answer["type"],
            format!("/problems/{kind}"),
            "{key}: {answer}"
        );
        assert_eq!(answer["setting"], setting, "{key}: {answer}");
    }
    let mut body = base();
    body.as_object_mut().unwrap().remove("member_names");
    let (status, answer) = json_of(&served, send("POST", "/api/zones", &body.to_string())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "member_names", "{answer}");
    let mut body = base();
    body.as_object_mut().unwrap().remove("primaries");
    let (_, answer) = json_of(&served, send("POST", "/api/zones", &body.to_string())).await;
    assert_eq!(answer["setting"], "primaries", "{answer}");
    assert!(meta_of(&served, "made").is_none());
}

/// A secondary catalog zone is made with its `zone.toml` alone, and reads as one. A repeat of its
/// key gives its first answer, and the same body without `max_members` is another command, as is
/// a primary with `member_of: null` against one with none (form 6). Break: form 5 for a
/// secondary catalog zone.
#[tokio::test]
async fn post_makes_a_secondary_catalog() {
    let served = operator();
    let body = json!({"id": "made", "name": "made.example", "kind": "secondary_catalog",
                      "primaries": ["192.0.2.53"], "member_names": ["x.example", "y.example"],
                      "max_members": 20, "zonemd": "verify"});
    let keyed = |body: &Value, key: &str| {
        let mut request = send("POST", "/api/zones", &body.to_string());
        request
            .headers_mut()
            .insert("idempotency-key", key.parse().unwrap());
        request
    };
    let (status, first) = json_of(&served, keyed(&body, "k-made")).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        meta_of(&served, "made").as_deref(),
        Some(
            "name = \"made.example\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.53\"]\n\
             member_names = [\"x.example\", \"y.example\"]\nmax_members = 20\nzonemd = \"verify\"\n"
        )
    );
    let (status, again) = json_of(&served, keyed(&body, "k-made")).await;
    assert_eq!((status, &again), (StatusCode::OK, &first));
    let read = json_of(&served, get("/api/zones/made")).await.1;
    assert_eq!(read["kind"], "secondary_catalog", "{read}");
    assert_eq!(
        read["catalog"]["member_names"],
        json!(["x.example.", "y.example."])
    );
    let identity = |body: Value| {
        let asked: crate::zone_changes::NewZone = serde_json::from_value(body).unwrap();
        format!("{:?}", crate::zone_changes::new_zone_identity(&asked))
    };
    let mut other = body.clone();
    other.as_object_mut().unwrap().remove("max_members");
    assert_ne!(identity(body.clone()), identity(other));
    let plain = json!({"id": "p", "name": "p.example"});
    let mut nulled = plain.clone();
    nulled["member_of"] = Value::Null;
    assert_ne!(identity(plain), identity(nulled));
}

/// `PATCH` of each key that the sync writes, in each spelling and as `null`, is `422 zone-key`
/// with the key in `setting`, and the words name the catalog of a member. The keys of a catalog
/// and a member setting of a member land. Break: only the first key of a batch checked.
#[tokio::test]
async fn patch_refuses_the_keys_of_the_sync() {
    let served = operator();
    for (body, key) in [
        (json!({"member_of": "other"}), "member_of"),
        (json!({"\"member_label\"": "x"}), "member_label"),
        (json!({"'member_groups'": ["slow"]}), "member_groups"),
        (json!({"enabled": false, "member_of": null}), "member_of"),
    ] {
        let (status, answer) = json_of(
            &served,
            send("PATCH", "/api/zones/shop-b", &body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-key", "{answer}");
        assert_eq!(answer["setting"], key, "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("catalog zone catalog"),
            "{answer}"
        );
    }
    let (status, answer) = json_of(
        &served,
        send(
            "PATCH",
            "/api/zones/plain-test",
            r#"{"member_of": "catalog"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(
        answer["detail"].as_str().unwrap().contains("only the sync"),
        "{answer}"
    );
    let (status, answer) = json_of(
        &served,
        send(
            "PATCH",
            "/api/zones/catalog",
            r#"{"max_members": 30, "member_names": ["partner.example", "lab.example"]}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = json_of(
        &served,
        send(
            "PATCH",
            "/api/zones/shop-b",
            r#"{"min_refresh": 1200, "primaries": null}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// `DELETE` of a member is `409 catalog-member`, also with its catalog off, and nothing goes.
/// Break: the refusal only where the catalog is on.
#[tokio::test]
async fn delete_of_a_member_is_refused() {
    let served = operator();
    for round in 0..2 {
        let (status, answer) = json_of(&served, send("DELETE", "/api/zones/shop-b", "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{round}: {answer}");
        assert_eq!(answer["type"], "/problems/catalog-member", "{answer}");
        assert!(answer.get("setting").is_none(), "{answer}");
        assert!(meta_of(&served, "shop-b").is_some());
        let (status, answer) = json_of(
            &served,
            send("PATCH", "/api/zones/catalog", r#"{"enabled": false}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

/// `DELETE` of a catalog with two members deletes the three directories in one revision, and the
/// other catalog and its member stay. Break: the files of the one directory of the catalog.
#[tokio::test]
async fn delete_of_a_catalog_takes_its_members() {
    let served = operator();
    let before = served.manager.verified_current().unwrap().unwrap();
    let (status, answer) = json_of(&served, send("DELETE", "/api/zones/catalog", "")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["revision"], before.value() + 1, "one revision");
    for id in ["catalog", "shop-a", "shop-b"] {
        assert!(meta_of(&served, id).is_none(), "{id}");
    }
    for id in ["other", "shop-y", "cat", "plain-test"] {
        assert!(meta_of(&served, id).is_some(), "{id}");
    }
}

/// What a deletion of `catalog` leaves, where `step` lands as another writer between the read of
/// the view and the read of the files of the first attempt.
async fn delete_with(served: &Served, step: Box<dyn FnOnce()>) -> (StatusCode, Value) {
    super::BEFORE_THE_DELETE.with(|steps| steps.borrow_mut().push(step));
    let answer = json_of(served, send("DELETE", "/api/zones/catalog", "")).await;
    super::BEFORE_THE_DELETE.with(|steps| steps.borrow_mut().clear());
    answer
}

/// A deletion of a catalog while another writer moves its members: each attempt builds the set of
/// the member directories again from its own view. (1) A member added to the catalog goes too.
/// (2) A member that moves to `other` with its id stays, with `other` and its member. (3) A member
/// that the catalog drops and `other` makes again at the same id stays. (4) A member that the
/// catalog drops and makes again goes. Breaks: the set of the first attempt kept for the next; no
/// base on the change.
#[tokio::test]
async fn delete_of_a_catalog_reads_its_members_again_at_each_attempt() {
    let to_other = |text: String| text.replace("member_of = \"catalog\"", "member_of = \"other\"");
    // (1)
    let served = operator();
    let step: Box<dyn FnOnce()> = {
        let manager = std::sync::Arc::clone(&served.manager);
        let shop_c = member("c.partner.example", "cccccccc", "");
        Box::new(move || {
            submit(&manager, "add", vec![made("shop-c", shop_c)]);
        })
    };
    let (status, answer) = delete_with(&served, step).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for id in ["catalog", "shop-a", "shop-b", "shop-c"] {
        assert!(meta_of(&served, id).is_none(), "added: {id}");
    }
    // (2)
    let served = operator();
    let moved = to_other(member("b.partner.example", "bbbbbbbb", ""));
    let step: Box<dyn FnOnce()> = {
        let manager = std::sync::Arc::clone(&served.manager);
        Box::new(move || submit(&manager, "move", vec![replaced("shop-b", moved)]))
    };
    let (status, answer) = delete_with(&served, step).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&served, "shop-a").is_none());
    for id in ["shop-b", "other", "shop-y"] {
        assert!(meta_of(&served, id).is_some(), "moved: {id}");
    }
    // (3) and (4)
    for (to, stays) in [(true, true), (false, false)] {
        let served = operator();
        let again = member("b.partner.example", "b2b2b2b2", "");
        let again = if to { to_other(again) } else { again };
        let step: Box<dyn FnOnce()> = {
            let manager = std::sync::Arc::clone(&served.manager);
            Box::new(move || {
                submit(&manager, "drop", vec![gone("shop-b")]);
                submit(&manager, "again", vec![made("shop-b", again)]);
            })
        };
        let (status, answer) = delete_with(&served, step).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            meta_of(&served, "shop-b").is_some(),
            stays,
            "made again under other: {to}"
        );
        assert!(meta_of(&served, "other").is_some());
    }
}

fn made(id: &str, content: String) -> config::Payload {
    config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
        content,
    }
}

fn replaced(id: &str, content: String) -> config::Payload {
    config::Payload::ReplaceFile {
        path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
        content,
    }
}

fn gone(id: &str) -> config::Payload {
    config::Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
    }
}

/// Submit `payloads` as one revision of the files, as another writer.
fn submit(manager: &config::ConfigManager, name: &str, payloads: Vec<config::Payload>) {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(payloads),
            },
            UnixSeconds::new(now),
        )
        .expect("the change of the other writer");
}

/// A deletion of a catalog that lists a member which a produced catalog lists too deletes the
/// member by its `member_of`, and the produced catalog, its other member and the zone that names
/// it stay; the produced catalog lists one member fewer. Break: the members picked by the key of
/// the produced catalog.
#[tokio::test]
async fn delete_of_a_catalog_goes_by_member_of_alone() {
    let served = operator();
    let (status, answer) = json_of(
        &served,
        send("PATCH", "/api/zones/plain-test", r#"{"catalog": "cat"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let members = |read: &Value| -> Vec<String> {
        read["catalog"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["zone"].as_str().unwrap().to_owned())
            .collect()
    };
    let read = json_of(&served, get("/api/zones/cat")).await.1;
    let mut listed = members(&read);
    listed.sort();
    assert_eq!(listed, ["plain-test", "shop-a"]);
    let (status, answer) = json_of(&served, send("DELETE", "/api/zones/catalog", "")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&served, "shop-a").is_none());
    for id in ["cat", "plain-test", "other", "shop-y"] {
        assert!(meta_of(&served, id).is_some(), "{id}");
    }
    let read = json_of(&served, get("/api/zones/cat")).await.1;
    assert_eq!(members(&read), ["plain-test"]);
}

/// The routes of the records answer `409 zone-kind` on a secondary catalog zone, with its own
/// words. Break: the words of a secondary first.
#[tokio::test]
async fn the_record_routes_refuse_a_secondary_catalog() {
    let served = operator();
    let (status, answer) = json_of(&served, send("POST", "/api/zones/catalog/freeze", "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-kind");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .contains("is a secondary catalog zone"),
        "{answer}"
    );
}

/// A convert into a secondary catalog zone is `422 invalid-zone` with `setting` `kind`, before a
/// key of another kind. Break: the check after the keys, which then names `name_server`.
#[tokio::test]
async fn a_convert_into_a_secondary_catalog_is_refused() {
    let served = operator();
    let (status, answer) = json_of(
        &served,
        send(
            "POST",
            "/api/zones/plain-test/convert",
            r#"{"kind": "secondary_catalog", "name_server": "ns.plain.test"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/invalid-zone");
    assert_eq!(answer["setting"], "kind", "{answer}");
}

/// A viewer gets `403` on `POST`, `PATCH` and `DELETE` of a secondary catalog zone, and nothing
/// changes. The socket makes, changes and deletes one.
#[tokio::test]
async fn a_viewer_is_refused_and_the_socket_writes() {
    let viewer = served_with(Role::Viewer, &[("catalog", CATALOG)]);
    let body = json!({"id": "made", "name": "made.example", "kind": "secondary_catalog",
                      "primaries": ["192.0.2.53"], "member_names": ["x.example"]})
    .to_string();
    for (method, path, body) in [
        ("POST", "/api/zones", body.as_str()),
        ("PATCH", "/api/zones/catalog", r#"{"max_members": 9}"#),
        ("DELETE", "/api/zones/catalog", ""),
    ] {
        let (status, answer) = json_of(&viewer, send(method, path, body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}");
    }
    assert!(meta_of(&viewer, "catalog").is_some());
    let socket = |method: &str, path: &str, body: &str| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        // The server's own uid on the socket.
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request
    };
    for (method, path, body) in [
        ("POST", "/api/zones", body.as_str()),
        ("PATCH", "/api/zones/made", r#"{"max_members": 9}"#),
        ("DELETE", "/api/zones/made", ""),
    ] {
        let (status, answer) = json_of(&viewer, socket(method, path, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {answer}");
    }
    assert!(meta_of(&viewer, "made").is_none());
}

/// The document shows `member_names` and `max_members` on the body of `POST /api/zones`, and none
/// of the three keys that only the sync writes, which the route refuses. Break: the schema of the
/// three keys kept.
#[test]
fn the_body_of_a_new_zone_shows_no_key_of_the_sync() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let properties = &document["components"]["schemas"]["NewZone"]["properties"];
    for key in ["member_names", "max_members"] {
        assert!(properties.get(key).is_some(), "{key}: {properties}");
    }
    for key in ["member_of", "member_label", "member_groups"] {
        assert!(properties.get(key).is_none(), "{key}: {properties}");
    }
}
