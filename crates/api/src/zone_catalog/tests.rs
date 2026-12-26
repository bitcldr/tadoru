//! The catalog zones in the zone routes, through the real router: the kind and the object
//! `catalog` of a read, the version of its records, `POST` of a catalog with its refusals, `PATCH`
//! of the keys of a catalog and of a member, `409 catalog-in-use` on `DELETE`, and the `409
//! zone-kind` of each route that changes records.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use crate::zones::tests::{call, get};

/// The `zone.toml` of the catalog zone `catalog` of the fixture.
const CATALOG: &str = "name = \"catalog.invalid\"\nkind = \"catalog\"\n\
                       query_from = [\"192.0.2.0/24\", \"127.0.0.0/8\"]\nnotify = [\"192.0.2.53\"]\n\
                       [[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";

/// The `records.zone` of a member of the fixture at `apex`.
pub(super) fn records(apex: &str) -> String {
    format!(
        "$ORIGIN {apex}.\n$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n"
    )
}

/// The file `name` of the zone `id`, written new.
pub(super) fn file(id: &str, name: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content: content.into(),
    }
}

/// A primary `id` at `apex` with the extra keys `keys` in its `zone.toml`.
pub(super) fn primary(id: &str, apex: &str, keys: &str) -> [config::Payload; 2] {
    [
        file(id, "zone.toml", &format!("name = \"{apex}\"\n{keys}")),
        file(id, "records.zone", &records(apex)),
    ]
}

/// Submit `files` in one revision of the filesystem.
pub(super) fn submit(manager: &config::ConfigManager, name: &str, files: Vec<config::Payload>) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(1_791_374_400),
        )
        .unwrap();
}

/// A server whose caller has `role`, with the catalog zone `catalog` at `catalog.invalid` and its
/// members `example-com` (the group `operator-x-foo`), `m1335177` at `m1335177.example` and
/// `m161296` at `m161296.example`, whose labels meet at the salt 0. A second catalog zone
/// `catalog2` lists `example-org`, which leaves it for `catalog`. `lone` is a primary in no
/// catalog, and `empty` a catalog zone that no zone names. `example-org` is turned off. The router
/// is the one of the socket.
pub(super) fn fixture(role: Role) -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
    fixture_on(role, crate::Door::Socket)
}

/// [`fixture`], on the router of `door`.
pub(super) fn fixture_on(
    role: Role,
    door: crate::Door,
) -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
    let (dir, state, manager, _token) = crate::testing::served_as(role);
    let mut files = vec![
        file("catalog", "zone.toml", CATALOG),
        file(
            "catalog2",
            "zone.toml",
            "name = \"catalog2.invalid\"\nkind = \"catalog\"\n",
        ),
        file(
            "empty",
            "zone.toml",
            "name = \"empty.invalid\"\nkind = \"catalog\"\n",
        ),
    ];
    for (id, apex, keys) in [
        (
            "example-com",
            "example.com",
            "catalog = \"catalog\"\ncatalog_groups = [\"operator-x-foo\"]\n",
        ),
        ("m1335177", "m1335177.example", "catalog = \"catalog\"\n"),
        ("m161296", "m161296.example", "catalog = \"catalog\"\n"),
        (
            "example-org",
            "example.org",
            "enabled = false\ncatalog = \"catalog\"\ncatalog_leaving = \"catalog2\"\n",
        ),
        ("lone", "lone.test", ""),
    ] {
        files.extend(primary(id, apex, keys));
    }
    submit(&manager, "catalogs", files);
    (dir, crate::testing::router(state, door), manager)
}

/// A request with the token of the test server, as JSON where `body` is not empty.
pub(super) fn ask(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    if !body.is_empty() {
        request = request.header("content-type", "application/json");
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// The status and the body of a request, the body read as JSON.
pub(super) async fn json_of(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// The read of the zone `id`.
pub(super) async fn read(router: &Router, id: &str) -> Value {
    let (status, body) = json_of(router, get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{id}: {body}");
    body
}

/// The member `zone` of the object `catalog` of `row`.
pub(super) fn member<'r>(row: &'r Value, zone: &str) -> Option<&'r Value> {
    row["catalog"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["zone"] == zone)
}

/// The list and one read give the kind `catalog` to a catalog zone, and `primary` to its member.
/// Break: the kind from the origin of the zone alone, which makes a catalog a primary.
#[tokio::test]
async fn a_catalog_zone_has_its_kind() {
    let (_dir, router, _manager) = fixture(Role::Viewer);
    let (status, list) = json_of(&router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let kind_of = |id: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .map(|row| row["kind"].clone())
    };
    assert_eq!(kind_of("catalog"), Some(json!("catalog")));
    assert_eq!(kind_of("catalog2"), Some(json!("catalog")));
    assert_eq!(kind_of("example-com"), Some(json!("primary")));
    let catalog = read(&router, "catalog").await;
    assert_eq!(catalog["kind"], "catalog", "{catalog}");
    assert_eq!(catalog["state"], "static", "{catalog}");
    assert_eq!(read(&router, "example-com").await["kind"], "primary");
}

/// Each field of each member: the id, the name with its final dot, the label (`xcagvnti` for
/// `example.com` at the epoch 0, the known vector), the groups, `coo` `null` in the catalog of
/// `catalog` and the name of that catalog in the catalog of `catalog_leaving`, and the salt. The
/// members come in the order of their labels. Break: a field dropped, or `coo` from the wrong
/// catalog.
#[tokio::test]
async fn each_member_has_each_field() {
    let (_dir, router, _manager) = fixture(Role::Viewer);
    let catalog = read(&router, "catalog").await;
    let example = member(&catalog, "example-com").expect("example-com is a member");
    assert_eq!(
        example,
        &json!({"zone": "example-com", "name": "example.com.", "label": "xcagvnti",
                "groups": ["operator-x-foo"], "coo": null, "salt": 0}),
    );
    let members = catalog["catalog"]["members"].as_array().unwrap();
    let mut zones: Vec<&str> = members
        .iter()
        .map(|member| member["zone"].as_str().unwrap())
        .collect();
    zones.sort_unstable();
    assert_eq!(
        zones,
        ["example-com", "example-org", "m1335177", "m161296"],
        "{catalog}"
    );
    let labels: Vec<&str> = members
        .iter()
        .map(|member| member["label"].as_str().unwrap())
        .collect();
    let mut sorted = labels.clone();
    sorted.sort_unstable();
    assert_eq!(labels, sorted, "{catalog}");
    let staying = member(&catalog, "example-org").unwrap();
    assert_eq!(staying["coo"], Value::Null, "{staying}");
    let leaving = read(&router, "catalog2").await;
    let left = member(&leaving, "example-org").expect("the leaving catalog lists it");
    assert_eq!(left["coo"], "catalog.invalid.", "{left}");
    assert_eq!(left["name"], "example.org.", "{left}");
    assert_eq!(
        left["label"], staying["label"],
        "the label moves with the zone"
    );
    assert_eq!(leaving["catalog"]["members"].as_array().unwrap().len(), 1);
    let empty = read(&router, "empty").await;
    assert_eq!(empty["catalog"], json!({"members": []}), "{empty}");
}

/// `m161296.example` meets `m1335177.example` at the salt 0, so it takes the salt 1 and names the
/// member that it meets, and the two labels differ. Control: at `catalog_epoch = 1` the two do not
/// meet, so each has the salt 0 and no `meets`. Break: the salt always 0, or `meets` on the member
/// whose name comes first.
#[tokio::test]
async fn a_member_whose_label_meets_another_takes_a_salt() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let catalog = read(&router, "catalog").await;
    let first = member(&catalog, "m1335177").unwrap();
    let second = member(&catalog, "m161296").unwrap();
    assert_eq!(first["salt"], 0, "{first}");
    assert!(first.get("meets").is_none(), "{first}");
    assert_eq!(second["salt"], 1, "{second}");
    assert_eq!(second["meets"], "m1335177.example.", "{second}");
    assert_ne!(first["label"], second["label"]);

    for (id, apex) in [
        ("m1335177", "m1335177.example"),
        ("m161296", "m161296.example"),
    ] {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(format!("epoch-{id}")).unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
                        content: format!(
                            "name = \"{apex}\"\ncatalog = \"catalog\"\ncatalog_epoch = 1\n"
                        ),
                    },
                },
                UnixSeconds::new(1_791_374_400),
            )
            .unwrap();
    }
    let catalog = read(&router, "catalog").await;
    for id in ["m1335177", "m161296"] {
        let one = member(&catalog, id).unwrap();
        assert_eq!(one["salt"], 0, "{one}");
        assert!(one.get("meets").is_none(), "{one}");
    }
}

/// A catalog zone has no `ns_ttl`, `record_expiry` and `expiry`, which are of a primary, and keeps
/// `replication`, which shows its `notify` and its transfer rules. A primary has no object
/// `catalog`. A catalog zone turned off still lists its members. Break: the object on every zone,
/// or an off catalog read as empty.
#[tokio::test]
async fn the_read_of_a_catalog_holds_its_own_fields() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let catalog = read(&router, "catalog").await;
    for key in ["ns_ttl", "record_expiry", "expiry"] {
        assert!(catalog.get(key).is_none(), "{key}: {catalog}");
    }
    assert!(catalog.get("replication").is_some(), "{catalog}");
    let lone = read(&router, "lone").await;
    assert!(lone.get("catalog").is_none(), "{lone}");
    assert!(lone.get("ns_ttl").is_some(), "{lone}");

    let (status, body) = json_of(
        &router,
        ask("PATCH", "/api/zones/catalog", &[], r#"{"enabled": false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let off = read(&router, "catalog").await;
    assert_eq!(off["enabled"], false, "{off}");
    assert_eq!(off["catalog"]["members"].as_array().unwrap().len(), 4);
}

/// The records and the export of a catalog zone read its build: the PTR of each member and the TXT
/// `"2"` of `version`. A member added moves the version, and a page that names the old version is
/// `409 version-moved`. Break: the version of the directory of the catalog alone, which a member
/// leaves as it was.
#[tokio::test]
async fn the_records_of_a_catalog_follow_its_members() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let (status, tag, body) = call(&router, get("/api/zones/catalog/records")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    let lines: Vec<&str> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["record"].as_str().unwrap())
        .collect();
    assert!(
        lines.iter().any(|line| line.starts_with("version.catalog.invalid.") && line.ends_with("TXT \"2\"")),
        "{body}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("xcagvnti.zones.catalog.invalid.")
                && line.ends_with("PTR example.com.")),
        "{body}"
    );
    let version = page["version"].as_str().unwrap().to_owned();
    let (status, _, export) = call(&router, get("/api/zones/catalog/export")).await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert!(
        export.contains("PTR\texample.com.") || export.contains("PTR example.com."),
        "{export}"
    );

    let (status, body) = json_of(
        &router,
        ask("PATCH", "/api/zones/lone", &[], r#"{"catalog": "catalog"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, moved, body) = call(&router, get("/api/zones/catalog/records")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(
        page["version"].as_str().unwrap(),
        version,
        "the member moved the version"
    );
    assert_ne!(moved, tag, "and the entity tag");
    assert!(body.contains("PTR lone.test."), "{body}");
    let old = format!("/api/zones/catalog/records?version={version}");
    let (status, body) = json_of(&router, get(&old)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/version-moved", "{body}");
}

/// A viewer reads the kind, the object `catalog` and the records of a catalog zone, and so does a
/// caller on the socket with no credential.
#[tokio::test]
async fn a_viewer_and_the_socket_read_a_catalog() {
    let (_dir, router, _manager) = fixture(Role::Viewer);
    assert_eq!(
        member(&read(&router, "catalog").await, "m161296").unwrap()["salt"],
        1
    );
    for path in [
        "/api/zones/catalog",
        "/api/zones/catalog/records",
        "/api/zones/catalog/export",
    ] {
        let mut request = Request::builder().uri(path).body(Body::empty()).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        if path == "/api/zones/catalog" {
            assert!(body.contains("\"kind\":\"catalog\""), "{body}");
            assert!(body.contains("\"label\":\"xcagvnti\""), "{body}");
        }
    }
}

/// `POST` of a catalog zone writes its `zone.toml` alone, of kind `catalog`, as an operator and
/// over the socket, and the new zone reads as a catalog with no member. A repeat of the key gets
/// the first answer. A viewer gets `403`. Break: a `records.zone` written for the new kind.
#[tokio::test]
async fn a_catalog_zone_is_made_with_its_file_alone() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let body = r#"{"id": "cat3", "name": "cat3.invalid", "kind": "catalog"}"#;
    let key = [("idempotency-key", "make-cat3")];
    let (status, first) = json_of(&router, ask("POST", "/api/zones", &key, body)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, again) = json_of(&router, ask("POST", "/api/zones", &key, body)).await;
    assert_eq!((status, &again), (StatusCode::OK, &first));
    let directory = manager.roots().config.path.join("zones").join("cat3");
    assert_eq!(
        std::fs::read_to_string(directory.join("zone.toml")).unwrap(),
        "name = \"cat3.invalid\"\nkind = \"catalog\"\n"
    );
    assert!(!directory.join("records.zone").exists());
    let made = read(&router, "cat3").await;
    assert_eq!(made["kind"], "catalog", "{made}");
    assert_eq!(made["catalog"], json!({"members": []}), "{made}");

    let mut local = Request::builder()
        .method("POST")
        .uri("/api/zones")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"id": "cat4", "name": "cat4.invalid", "kind": "catalog"}"#,
        ))
        .unwrap();
    local
        .extensions_mut()
        .insert(crate::Local { uid: 0, pid: None });
    let (status, body) = json_of(&router, local).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(read(&router, "cat4").await["kind"], "catalog");

    let (_dir, viewer, _manager) = fixture(Role::Viewer);
    let made = r#"{"id": "cat5", "name": "cat5.invalid", "kind": "catalog"}"#;
    let (status, body) = json_of(&viewer, ask("POST", "/api/zones", &[], made)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// `POST` of a catalog zone with a key of another kind is `422 invalid-zone`, one key at a time,
/// an empty list included, and nothing is made. With two keys, `setting` names the first in the
/// order of the fields. Break: a key of a primary or of a stub let through to a catalog, or the
/// keys of a stub judged first.
#[tokio::test]
async fn a_catalog_zone_takes_no_key_of_another_kind() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    for (key, value) in [
        ("name_server", json!("ns.cat.invalid")),
        ("addresses", json!(["192.0.2.2"])),
        ("addresses", json!([])),
        ("serial", json!("date")),
        ("primaries", json!(["192.0.2.9"])),
        ("primaries", json!([])),
        ("servers", json!([{"name": "ns.example.net"}])),
        ("servers", json!([])),
    ] {
        let mut body = json!({"id": "cat", "name": "cat.invalid", "kind": "catalog"});
        body[key] = value.clone();
        let (status, answer) =
            json_of(&router, ask("POST", "/api/zones", &[], &body.to_string())).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{key} {value}: {answer}"
        );
        assert_eq!(answer["type"], "/problems/invalid-zone", "{key}: {answer}");
        assert_eq!(answer["setting"], key, "{key}: {answer}");
        assert!(
            answer["detail"].as_str().unwrap().contains(key),
            "{key}: {answer}"
        );
    }
    // Two keys: the refusal names the first in the order of the fields, `name_server` before
    // `primaries`.
    let body = json!({"id": "cat", "name": "cat.invalid", "kind": "catalog",
                      "name_server": "ns.x.", "primaries": ["192.0.2.9"]});
    let (status, answer) =
        json_of(&router, ask("POST", "/api/zones", &[], &body.to_string())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "name_server", "{answer}");
    let (status, _) = json_of(&router, get("/api/zones/cat")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `POST` of a catalog zone at a wildcard name, at the root, or at a name of 235 octets is refused
/// with the setting `name`, and one of 234 octets is made. Break: the kind skipping the check of
/// its apex.
#[tokio::test]
async fn a_catalog_zone_name_is_held_to_its_bound() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    // 3 labels of 63 octets, one of `rest`, and `invalid`: each label adds its length octet, and
    // the root adds 1.
    let name_of = |rest: usize| {
        let long = "a".repeat(63);
        format!("{long}.{long}.{long}.{}.invalid", "b".repeat(rest))
    };
    // 64 * 3 + (rest + 1) + 8 + 1 = 234 at rest 32.
    for (id, name, made) in [
        ("wild", String::from("*.wild.invalid"), false),
        ("root", String::from("."), false),
        ("long", name_of(33), false),
        ("bound", name_of(32), true),
    ] {
        let body = json!({"id": id, "name": name, "kind": "catalog"}).to_string();
        let (status, answer) = json_of(&router, ask("POST", "/api/zones", &[], &body)).await;
        match made {
            true => assert_eq!(status, StatusCode::OK, "{id}: {answer}"),
            false => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {answer}");
                assert_eq!(answer["setting"], "name", "{id}: {answer}");
            }
        }
    }
}

/// `PATCH` of a catalog zone takes `query_from`, `notify` and `transfer.allow`, and refuses each
/// key of a primary or of a stub with `422` and the key in `setting`. Break: a key of another kind
/// written into the file of a catalog.
#[tokio::test]
async fn the_settings_of_a_catalog_zone_are_held_to_its_kind() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let body = r#"{"query_from": ["10.0.0.0/8"], "notify": ["192.0.2.54"],
                   "transfer.allow": [{"from": ["192.0.2.54"]}]}"#;
    let (status, answer) = json_of(&router, ask("PATCH", "/api/zones/catalog", &[], body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let file = std::fs::read_to_string(manager.roots().config.path.join("zones/catalog/zone.toml"))
        .unwrap();
    assert!(
        file.contains("10.0.0.0/8") && file.contains("192.0.2.54"),
        "{file}"
    );
    for (key, value) in [
        ("ns_ttl", json!(300)),
        ("default_ttl", json!(300)),
        ("serial", json!("date")),
        ("record_expiry", json!(true)),
        ("primaries", json!(["192.0.2.9"])),
        ("dnssec", json!("validate")),
    ] {
        let body = json!({ key: value }).to_string();
        let (status, answer) =
            json_of(&router, ask("PATCH", "/api/zones/catalog", &[], &body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
        assert_eq!(answer["setting"], key, "{key}: {answer}");
    }
}

/// `PATCH` of a primary takes the keys of a member, and the read of its catalog zone shows each:
/// the groups, the epoch, and `null` that takes the zone out of the catalog. A key that names no
/// catalog zone, a `catalog_leaving` equal to `catalog`, nine groups, an epoch past 65535 and a
/// key of a member without `catalog` are each `422` with the key in `setting`. Break: a key of a
/// member that the read of the catalog does not follow.
#[tokio::test]
async fn the_keys_of_a_member_change_its_catalog() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let patch = |body: &str| ask("PATCH", "/api/zones/lone", &[], body);
    let (status, answer) = json_of(
        &router,
        patch(r#"{"catalog": "catalog", "catalog_groups": ["a", "b"], "catalog_epoch": 7}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let catalog = read(&router, "catalog").await;
    let lone = member(&catalog, "lone").expect("lone joined");
    assert_eq!(lone["groups"], json!(["a", "b"]), "{lone}");
    let at_seven = lone["label"].clone();
    let (status, answer) = json_of(&router, patch(r#"{"catalog_epoch": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let catalog = read(&router, "catalog").await;
    assert_ne!(
        member(&catalog, "lone").unwrap()["label"],
        at_seven,
        "a new epoch, a new label"
    );

    let nine: Vec<String> = (0..9).map(|group| format!("g{group}")).collect();
    for (body, setting) in [
        (json!({"catalog": "lone"}), "catalog"),
        (json!({"catalog": "no-zone"}), "catalog"),
        (json!({"catalog_leaving": "catalog"}), "catalog_leaving"),
        (json!({"catalog_groups": nine}), "catalog_groups"),
        (json!({"catalog_epoch": 65_536}), "catalog_epoch"),
    ] {
        let (status, answer) = json_of(&router, patch(&body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["setting"], setting, "{body}: {answer}");
    }
    let (status, answer) = json_of(
        &router,
        patch(r#"{"catalog": null, "catalog_groups": null}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(member(&read(&router, "catalog").await, "lone").is_none());
    let (status, answer) = json_of(&router, patch(r#"{"catalog_groups": ["a"]}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "catalog_groups", "{answer}");
}

/// `DELETE` of a catalog zone that zones name is `409 catalog-in-use`, with the ids of those zones
/// in `zones`, sorted, the zone of `catalog_leaving` among them, and the catalog stays. A repeat
/// of its key gets the `409 already-refused` with the same words. Control: a catalog zone that no zone names is deleted. Break:
/// `zones` from the key `catalog` alone.
#[tokio::test]
async fn a_catalog_zone_that_zones_name_is_not_deleted() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let key = [("idempotency-key", "drop-catalog")];
    let (status, first) = json_of(&router, ask("DELETE", "/api/zones/catalog", &key, "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    assert_eq!(first["type"], "/problems/catalog-in-use", "{first}");
    assert_eq!(
        first["zones"],
        json!(["example-com", "example-org", "m1335177", "m161296"]),
        "{first}"
    );
    let (status, again) = json_of(&router, ask("DELETE", "/api/zones/catalog", &key, "")).await;
    // The key keeps the first refusal, as every route keeps one: `already-refused` with its words.
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert_eq!(again["detail"], first["detail"], "{again}");
    let (status, leaving) = json_of(&router, ask("DELETE", "/api/zones/catalog2", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{leaving}");
    assert_eq!(leaving["zones"], json!(["example-org"]), "{leaving}");
    assert_eq!(read(&router, "catalog").await["kind"], "catalog");

    let (status, body) = json_of(&router, ask("DELETE", "/api/zones/empty", &[], "")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = json_of(&router, get("/api/zones/empty")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body.get("zones").is_none(), "{body}");
}

/// Each route that changes the records of a zone answers `409 zone-kind` for a catalog zone, with
/// the setting `kind`, or the rule `kind` on the two routes that answer a problem of records.
/// Control: the same request on the primary `lone` does not meet that refusal. Break: the check
/// dropped from one route.
#[tokio::test]
async fn the_routes_of_records_refuse_a_catalog_zone() {
    let routes: [(&str, &str, &str, &str); 8] = [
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
        ("PUT", "import", "text/plain", "@"),
        ("POST", "freeze", "", ""),
        ("POST", "thaw", "", ""),
        ("POST", "checkpoint", "", ""),
        (
            "POST",
            "convert",
            "application/json",
            r#"{"kind": "stub", "primaries": ["192.0.2.9"]}"#,
        ),
        (
            "POST",
            "convert/check",
            "application/json",
            r#"{"kind": "stub", "primaries": ["192.0.2.9"]}"#,
        ),
    ];
    let (_dir, router, _manager) = fixture(Role::Operator);
    for (zone, apex) in [("catalog", "catalog.invalid"), ("lone", "lone.test")] {
        for (method, route, content_type, body) in routes {
            let body = match route {
                "import" => format!("{}x IN TXT \"a\"\n", records(apex)),
                _ => body.replace('@', apex),
            };
            // The two routes of a change of records take a key, and need one.
            let mut request = Request::builder()
                .method(method)
                .uri(format!("/api/zones/{zone}/{route}"))
                .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
                .header(
                    "idempotency-key",
                    format!("{zone}-{}", route.replace('/', "-")),
                );
            if !content_type.is_empty() {
                request = request.header("content-type", content_type);
            }
            let (status, answer) = json_of(&router, request.body(Body::from(body)).unwrap()).await;
            let refused = answer["type"] == "/problems/zone-kind";
            match zone {
                "catalog" => {
                    assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
                    assert!(refused, "{route}: {answer}");
                    let field = match route {
                        "records" | "records/import" => "rule",
                        _ => "setting",
                    };
                    assert_eq!(answer[field], "kind", "{route}: {answer}");
                    assert!(
                        answer["detail"]
                            .as_str()
                            .unwrap()
                            .contains("is a catalog zone"),
                        "{route}: {answer}"
                    );
                }
                _ => assert!(!refused, "{route}: {answer}"),
            }
        }
    }
}

/// A convert of a primary to `kind` `catalog` is `422 invalid-zone` with the setting `kind`, on
/// the convert and on its check, with a key of another kind beside it too, and the zone stays a
/// primary. Break: a convert that writes a catalog over the records of a primary, or that judges
/// the keys before the kind, which names `primaries`.
#[tokio::test]
async fn no_convert_makes_a_catalog_zone() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let bodies = [
        r#"{"kind": "catalog"}"#,
        r#"{"kind": "catalog", "primaries": ["192.0.2.9"]}"#,
    ];
    for (route, body) in ["convert", "convert/check"]
        .into_iter()
        .flat_map(|route| bodies.map(|body| (route, body)))
    {
        let (status, answer) = json_of(
            &router,
            ask("POST", &format!("/api/zones/lone/{route}"), &[], body),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{route}: {answer}"
        );
        assert_eq!(
            answer["type"], "/problems/invalid-zone",
            "{route}: {answer}"
        );
        assert_eq!(answer["setting"], "kind", "{route}: {answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("POST /api/zones"),
            "{answer}"
        );
    }
    assert_eq!(read(&router, "lone").await["kind"], "primary");
}

/// The refresh of a catalog zone is `409 zone-kind` with words that name a catalog zone, and not
/// those of a primary. Break: a catalog read as a primary that holds its own records.
#[tokio::test]
async fn a_catalog_zone_has_nothing_to_refresh() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let (status, answer) =
        json_of(&router, ask("POST", "/api/zones/catalog/refresh", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
    let detail = answer["detail"].as_str().unwrap();
    assert!(detail.contains("is a catalog zone"), "{answer}");
    assert!(!detail.contains("primary"), "{answer}");
    let (status, answer) = json_of(&router, ask("POST", "/api/zones/lone/refresh", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .contains("is a primary zone"),
        "{answer}"
    );
}

/// The version of the records of a catalog zone covers the digest of its build: two builds of
/// other records under one version of its files have two versions.
#[test]
fn the_version_of_a_catalog_covers_its_build() {
    let zone = |text: &str| {
        zone::Zone::read(
            zone::ZoneId::new("catalog").unwrap(),
            dns_proto::Name::from_text("catalog.invalid").unwrap(),
            text,
        )
        .unwrap()
    };
    let soa = "@ 0 IN SOA invalid. invalid. ( 1 3600 600 2419200 0 )\n@ 0 IN NS invalid.\n";
    let one = zone(soa);
    let two = zone(&format!("{soa}version 0 IN TXT \"2\"\n"));
    let version = super::records_version("00112233", &one);
    assert_eq!(version.len(), 32);
    assert_eq!(version, super::records_version("00112233", &one));
    assert_ne!(version, super::records_version("00112233", &two));
    assert_ne!(version, super::records_version("00112234", &one));
}
