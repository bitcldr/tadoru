//! The writes of the local root: `POST /api/zones` with `kind: "local_root"` and each refusal of
//! it, `PATCH` and `DELETE` of it, a convert into it, and the role of each of them: through the
//! handlers alone, where the guard does not answer first, and through the whole router.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use crate::zone_local_root::tests::harness::{RECURSE, ROOT_META, Rooted, rooted, rooted_with};

/// The `type`, `setting` and `detail` of a problem.
fn problem(answer: &Value) -> (String, Option<String>, String) {
    (
        answer["type"].as_str().unwrap_or_default().to_owned(),
        answer["setting"].as_str().map(str::to_owned),
        answer["detail"].as_str().unwrap_or_default().to_owned(),
    )
}

/// The `zone.toml` of zone `id` in the revision that runs, or `None`.
fn meta_of(rooted: &Rooted, id: &str) -> Option<String> {
    let revision = rooted.manager.verified_current().unwrap().unwrap();
    let files = rooted.manager.files_of(revision).unwrap();
    files
        .get(std::path::Path::new(&format!("zones/{id}/zone.toml")))
        .map(|(bytes, _)| String::from_utf8(bytes.clone()).unwrap())
}

/// An operator makes the local root with the built-in list and with its own sources: the answer
/// is `Applied`, and `zone.toml` holds the name, the kind and the sources alone. Break: a
/// `zone.toml` with no `primaries` for a body that names them.
#[tokio::test]
async fn an_operator_makes_the_local_root() {
    let rooted = rooted_with(Role::Operator, None, RECURSE);
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "root", "name": ".", "kind": "local_root"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer["revision"].is_u64(), "{answer}");
    assert_eq!(
        meta_of(&rooted, "root").as_deref(),
        Some("name = \".\"\nkind = \"local_root\"\n")
    );
    let rooted = rooted_with(Role::Operator, None, RECURSE);
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "root", "name": ".", "kind": "local_root",
                         "primaries": ["192.0.32.132", "192.0.47.132"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        meta_of(&rooted, "root").as_deref(),
        Some(
            "name = \".\"\nkind = \"local_root\"\nprimaries = [\"192.0.32.132\", \"192.0.47.132\"]\n"
        )
    );
    let read = rooted.one().await;
    assert_eq!(read["kind"], "local_root", "{read}");
    assert_eq!(read["local_root"]["sources"], "listed", "{read}");
}

/// Each `422 invalid-zone` of the local root, with its `setting`, and nothing recorded.
/// Break: each arm, one at a time.
#[tokio::test]
async fn each_refusal_of_a_new_local_root_names_its_setting() {
    let rooted = rooted_with(Role::Operator, None, RECURSE);
    let seventeen: Vec<String> = (1..=17).map(|at| format!("192.0.2.{at}")).collect();
    for (body, setting, words) in [
        (
            json!({"id": "root", "name": "com.", "kind": "local_root"}),
            "name",
            "so its name is \".\"",
        ),
        (
            json!({"id": "root", "name": "", "kind": "local_root"}),
            "name",
            "so its name is \".\"",
        ),
        (
            json!({"id": "root", "name": "a..b", "kind": "local_root"}),
            "name",
            "so its name is \".\"",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "primary"}),
            "name",
            "name is the root. A zone for the root answers every name",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "stub", "primaries": ["192.0.2.1"]}),
            "name",
            "name is the root",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "catalog"}),
            "name",
            "name is the root",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "secondary", "primaries": ["192.0.2.1"]}),
            "name",
            "name is the root",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "name_server": "ns.test"}),
            "name_server",
            "a local root takes id, the name \".\" and primaries alone",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "addresses": ["192.0.2.1"]}),
            "addresses",
            "a local root takes id",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root",
                   "servers": [{"name": "ns.test"}]}),
            "servers",
            "a local root takes id",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "serial": "date"}),
            "serial",
            "a local root takes id",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "zonemd": "require"}),
            "zonemd",
            "a local root always verifies ZONEMD",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "primaries": []}),
            "primaries",
            "its primaries hold no address",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "primaries": seventeen}),
            "primaries",
            "it names 17 primaries, and a local root holds 16",
        ),
        // The keys of a secondary catalog zone, and those that its sync writes in a member.
        (
            json!({"id": "root", "name": ".", "kind": "local_root",
                   "member_names": ["example."]}),
            "member_names",
            "member_names is a key of a secondary catalog zone, and this zone is the local root",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "max_members": null}),
            "max_members",
            "max_members is a key of a secondary catalog zone, and this zone is the local root",
        ),
        (
            json!({"id": "root", "name": ".", "kind": "local_root", "member_of": "cat"}),
            "member_of",
            "member_of is a key that the sync of a secondary catalog zone writes",
        ),
    ] {
        let (status, answer) = rooted.send("POST", "/api/zones", Some(&body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        let (kind, named, detail) = problem(&answer);
        assert_eq!(kind, "/problems/invalid-zone", "{body}: {answer}");
        assert_eq!(named.as_deref(), Some(setting), "{body}: {answer}");
        assert!(detail.contains(words), "{body}: {detail}");
        assert!(meta_of(&rooted, "root").is_none(), "{body}");
    }
}

/// A second local root at another id is refused by the applier, naming `kind` and both ids. A
/// manager with no hook of a test makes the local root by `POST` on the socket, and the read
/// of the zone gives its kind. Break: the judge refuses every revision that holds a local root.
#[tokio::test]
async fn the_applier_refuses_a_second_local_root_and_takes_the_first() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "the-root", "name": ".", "kind": "local_root"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (kind, setting, detail) = problem(&answer);
    assert_eq!(kind, "/problems/invalid-configuration", "{answer}");
    assert_eq!(setting.as_deref(), Some("kind"), "{answer}");
    assert!(detail.contains("zone root is a local root too"), "{detail}");

    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    let body = json!({"id": "root", "name": ".", "kind": "local_root"});
    let (status, answer) = Rooted::send_on(&router, "POST", "/api/zones", Some(&body), false).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer["revision"].as_u64().is_some(), "{answer}");
    let (status, read) = Rooted::send_on(&router, "GET", "/api/zones/root", None, false).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["kind"], "local_root", "{read}");
}

/// The document still gives the `422` of `POST /api/zones` with the refusal of a second
/// local root, and no longer says that this build serves no local root. Break: the old sentence
/// put back in the answer of the route.
#[test]
fn the_document_no_longer_refuses_the_kind() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let refused = document["paths"]["/api/zones"]["post"]["responses"]["422"]["description"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        refused.contains("a second local root (`setting` `kind`)"),
        "{refused}"
    );
    assert!(!refused.contains("serves no local root"), "{refused}");
}

/// The id of the local root is taken: a primary made at it, and a convert to it, are each `409
/// zone-exists`. Break: the local root out of `held_id`.
#[tokio::test]
async fn the_id_of_the_local_root_is_taken() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "root", "name": "root.test"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-exists", "{answer}");
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones/plain-test/convert",
            Some(&json!({"kind": "stub", "primaries": ["192.0.2.9"], "id": "root"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-exists", "{answer}");
    assert_eq!(answer["setting"], "id", "{answer}");
}

/// An import that makes a zone at the id of the local root is `409 zone-exists`, exactly, from the
/// route, before anything reaches the applier. Break: the local root out of `zone_import::made`.
#[tokio::test]
async fn an_import_at_the_id_of_the_local_root_is_refused() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let request = axum::http::Request::builder()
        .method("PUT")
        .uri("/api/zones/root/import?name=root.test")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "text/dns")
        .body(axum::body::Body::from(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.7\n",
        ))
        .unwrap();
    let rows = rooted
        .manager
        .audit(UnixSeconds::new(0), 1000)
        .unwrap()
        .len();
    let (status, _, body) = crate::zones::tests::call(&rooted.router(), request).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["type"], "/problems/zone-exists", "{answer}");
    // The route refuses it before the applier, which would refuse the file that exists too, and
    // record the refused command.
    assert_eq!(
        rooted
            .manager
            .audit(UnixSeconds::new(0), 1000)
            .unwrap()
            .len(),
        rows
    );
}

/// A convert into a local root is `409 zone-kind` with `setting` `kind`, on both routes, before
/// the keys: a body with a key of a primary hears the same. Break: the check after `made()`.
#[tokio::test]
async fn a_convert_into_a_local_root_is_409_zone_kind() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    for route in ["convert", "convert/check"] {
        for body in [
            json!({"kind": "local_root"}),
            json!({"kind": "local_root", "name_server": "ns.test"}),
        ] {
            let (status, answer) = rooted
                .send(
                    "POST",
                    &format!("/api/zones/plain-test/{route}"),
                    Some(&body),
                )
                .await;
            assert_eq!(status, StatusCode::CONFLICT, "{route} {body}: {answer}");
            let (kind, setting, detail) = problem(&answer);
            assert_eq!(kind, "/problems/zone-kind", "{answer}");
            assert_eq!(setting.as_deref(), Some("kind"), "{answer}");
            assert!(
                detail.contains("no zone turns into the local root"),
                "{detail}"
            );
        }
    }
}

/// Where the record of the revision that runs does not read, a convert of the local root that the
/// view holds is still `409 zone-kind` with `setting` `kind`, on both routes, and not the `404` of
/// no zone. Break: the check of the view after the read of the record.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_convert_of_the_local_root_is_409_where_the_record_does_not_read() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    crate::zone_convert::tests::damage_the_running_record(&rooted.manager, "NULL");
    let body = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    for route in ["convert", "convert/check"] {
        let (status, answer) = rooted
            .send("POST", &format!("/api/zones/root/{route}"), Some(&body))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        let (kind, setting, detail) = problem(&answer);
        assert_eq!(kind, "/problems/zone-kind", "{answer}");
        assert_eq!(setting.as_deref(), Some("kind"), "{answer}");
        assert!(detail.contains("the local root"), "{detail}");
    }
}

/// The keys that a `PATCH` of the local root takes: `enabled` turns it off, `primaries` lists its
/// sources, and `primaries: null` takes the built-in list. Break: the check of a hand edit
/// that refuses a local root.
#[tokio::test]
async fn a_patch_changes_the_keys_of_the_local_root() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let read = patched(&rooted, json!({"primaries": ["192.0.2.54"]})).await;
    assert_eq!(read["local_root"]["sources"], "listed", "{read}");
    assert_eq!(read["secondary"]["primaries"], json!(["192.0.2.54:53"]));
    let read = patched(&rooted, json!({"primaries": null})).await;
    assert_eq!(read["local_root"]["sources"], "built-in", "{read}");
    let read = patched(&rooted, json!({"enabled": false})).await;
    assert_eq!(read["local_root"]["reason"], "off", "{read}");
    assert_eq!(read["enabled"], false, "{read}");
}

/// A `PATCH` of the local root with `body`, which lands, and the read after it.
async fn patched(rooted: &Rooted, body: Value) -> Value {
    let (status, answer) = rooted.send("PATCH", "/api/zones/root", Some(&body)).await;
    assert_eq!(status, StatusCode::OK, "{body}: {answer}");
    rooted.one().await
}

/// The refusals of a `PATCH` of the local root: `name` and `kind` are `422 zone-key`, and each key
/// of another kind, an empty list and 17 sources are `422 invalid-configuration` with the key in
/// `setting`, the keys of a secondary catalog zone also as `null`, `{}` and `[]`. Break: the
/// refusal of the route of those keys on the local root.
#[tokio::test]
async fn a_patch_refuses_the_keys_that_a_local_root_does_not_take() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    for (body, kind) in [
        (json!({"name": "com."}), "/problems/zone-key"),
        (json!({"kind": "primary"}), "/problems/zone-key"),
    ] {
        let (status, answer) = rooted.send("PATCH", "/api/zones/root", Some(&body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["type"], kind, "{body}: {answer}");
    }
    let seventeen: Vec<String> = (1..=17).map(|at| format!("192.0.2.{at}")).collect();
    for (body, setting) in [
        (json!({"zonemd": "require"}), "zonemd"),
        (json!({"query_from": ["192.0.2.0/24"]}), "query_from"),
        (json!({"min_refresh": 600}), "min_refresh"),
        (json!({"default_ttl": 600}), "default_ttl"),
        (json!({"dnssec": "insecure"}), "dnssec"),
        (json!({"primaries": []}), "primaries"),
        (json!({"primaries": seventeen}), "primaries"),
        (json!({"member_names": ["example."]}), "member_names"),
        (json!({"max_members": 10}), "max_members"),
        (json!({"member": {"transfer": {"allow": []}}}), "member"),
        (json!({"group": [{"name": "edge"}]}), "group"),
        // The empty forms, which change nothing in the file, so only the route sees them.
        (json!({"member_names": null}), "member_names"),
        (json!({"max_members": null}), "max_members"),
        (json!({"member": null}), "member"),
        (json!({"member": {}}), "member"),
        (json!({"group": null}), "group"),
        (json!({"group": []}), "group"),
    ] {
        let (status, answer) = rooted.send("PATCH", "/api/zones/root", Some(&body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        let (kind, named, _) = problem(&answer);
        assert_eq!(kind, "/problems/invalid-configuration", "{body}: {answer}");
        assert_eq!(named.as_deref(), Some(setting), "{body}: {answer}");
    }
    assert_eq!(meta_of(&rooted, "root").as_deref(), Some(ROOT_META));
}

/// `POST /api/zones/{id}/check` of the local root: a change that its `PATCH` takes passes, and the
/// answer names the revision that it checked, and a key of a primary is refused with the `422` of
/// the `PATCH`, naming the key. Neither changes the revision in force, its `zone.toml`, or the
/// `zone.toml` of the checkout of the config root. Break: the routes do not find the local root
/// (`held_id` without it).
#[tokio::test]
async fn a_check_of_a_change_of_the_local_root_writes_nothing() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let before = rooted.manager.verified_current().unwrap();
    let checkout = rooted
        .manager
        .roots()
        .config
        .path
        .join("zones/root/zone.toml");
    let checked_out = std::fs::read_to_string(&checkout).unwrap();
    let body = json!({"enabled": false});
    let (status, answer) = rooted
        .send("POST", "/api/zones/root/check", Some(&body))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["unchanged"], false, "{answer}");
    assert!(answer["revision"].as_u64().is_some(), "{answer}");
    let body = json!({"serial": "increment"});
    let (status, answer) = rooted
        .send("POST", "/api/zones/root/check", Some(&body))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (kind, named, _) = problem(&answer);
    assert_eq!(kind, "/problems/invalid-configuration", "{answer}");
    assert_eq!(named.as_deref(), Some("serial"), "{answer}");
    assert_eq!(rooted.manager.verified_current().unwrap(), before);
    assert_eq!(meta_of(&rooted, "root").as_deref(), Some(ROOT_META));
    assert_eq!(std::fs::read_to_string(&checkout).unwrap(), checked_out);
}

/// `DELETE` of the local root lands, and the next revision holds none. Break: the `404` of a
/// zone that is not an operator zone or a stub kept for the local root.
#[tokio::test]
async fn a_delete_takes_the_local_root_out() {
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let (status, answer) = rooted.send("DELETE", "/api/zones/root", None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&rooted, "root").is_none());
    let view = rooted.manager.zones().zone_view().unwrap();
    assert!(view.snapshot.local_root.is_none());
}

/// An unknown key of the body of `POST`, such as `query_from`, gets the answer of today to an
/// unknown key, as any other unknown key does.
#[tokio::test]
async fn an_unknown_key_of_a_new_local_root_is_an_unknown_key() {
    let rooted = rooted_with(Role::Operator, None, RECURSE);
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "root", "name": ".", "kind": "local_root",
                         "query_from": ["192.0.2.0/24"]})),
        )
        .await;
    let (other_status, other) = rooted
        .send(
            "POST",
            "/api/zones",
            Some(&json!({"id": "root", "name": ".", "kind": "local_root", "nonsense": 1})),
        )
        .await;
    assert_eq!(status, other_status, "{answer} {other}");
    assert_eq!(answer["type"], other["type"], "{answer} {other}");
    assert_ne!(status, StatusCode::OK, "{answer}");
}

/// The requests of a viewer that a new refusal of this task would answer, sent to the handlers
/// alone, where the guard does not answer first: each is `403`, and no ask reaches the task.
/// Breaks: the role check of each handler weakened to a reader; the refusal of the name, of an
/// off or idle root, or of a convert into a local root moved above the role check.
#[tokio::test]
async fn a_viewer_meets_the_role_check_of_each_handler_first() {
    for (meta, server, method, path, body) in [
        (
            None,
            RECURSE,
            "POST",
            "/api/zones",
            Some(json!({"id": "root", "name": ".", "kind": "local_root"})),
        ),
        (
            None,
            RECURSE,
            "POST",
            "/api/zones",
            Some(json!({"id": "root", "name": "com.", "kind": "local_root"})),
        ),
        (
            Some(ROOT_META),
            RECURSE,
            "PATCH",
            "/api/zones/root",
            Some(json!({"enabled": false})),
        ),
        (Some(ROOT_META), RECURSE, "DELETE", "/api/zones/root", None),
        (
            Some(ROOT_META),
            RECURSE,
            "POST",
            "/api/zones/root/refresh",
            None,
        ),
        (
            Some("name = \".\"\nkind = \"local_root\"\nenabled = false\n"),
            RECURSE,
            "POST",
            "/api/zones/root/refresh",
            None,
        ),
        (
            Some(ROOT_META),
            "resolution = \"forward\"\n",
            "POST",
            "/api/zones/root/refresh",
            None,
        ),
        (
            Some(ROOT_META),
            RECURSE,
            "POST",
            "/api/zones/plain-test/convert",
            Some(json!({"kind": "local_root"})),
        ),
        (
            Some(ROOT_META),
            RECURSE,
            "POST",
            "/api/zones/plain-test/convert/check",
            Some(json!({"kind": "local_root"})),
        ),
    ] {
        let mut rooted = rooted_with(Role::Viewer, meta, server);
        let before = rooted.manager.verified_current().unwrap();
        let (status, answer) =
            Rooted::send_on(&rooted.handlers(), method, path, body.as_ref(), false).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {path} {body:?}: {answer}"
        );
        assert_eq!(rooted.queued(), 0, "{method} {path}");
        assert_eq!(rooted.manager.verified_current().unwrap(), before);
        // The whole router gives the same, through its guard.
        let (status, answer) = rooted.send(method, path, body.as_ref()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}");
        assert_eq!(rooted.queued(), 0, "{method} {path}");
    }
}

/// The server's own uid on the socket, with no credential, makes, patches, refreshes and deletes
/// the local root. Each lands, and the refresh asks the task once. Break: a socket path that
/// the kind refuses.
#[tokio::test]
async fn the_socket_makes_patches_refreshes_and_deletes_a_local_root() {
    let mut rooted = rooted_with(Role::Viewer, None, RECURSE);
    let asked = rooted.answer_asks(zone::RefreshAsked::Started {
        next_refresh_at: std::time::SystemTime::now(),
    });
    let router = rooted.router();
    let (status, answer) = Rooted::send_on(
        &router,
        "POST",
        "/api/zones",
        Some(&json!({"id": "root", "name": ".", "kind": "local_root"})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = Rooted::send_on(
        &router,
        "PATCH",
        "/api/zones/root",
        Some(&json!({"primaries": ["192.0.2.54"]})),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) =
        Rooted::send_on(&router, "POST", "/api/zones/root/refresh", None, true).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(asked.lock().unwrap().len(), 1);
    let (status, answer) = Rooted::send_on(&router, "DELETE", "/api/zones/root", None, true).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The command of a new local root is form 3 with its kind line, so it is never the command of a
/// primary. Break: no kind line for the local root.
#[test]
fn the_command_of_a_new_local_root_names_its_kind() {
    let asked: super::NewZone =
        serde_json::from_value(json!({"id": "root", "name": ".", "kind": "local_root"})).unwrap();
    let config::Payload::CreateFile { content, .. } = super::new_zone_identity(&asked) else {
        panic!("the identity is a file");
    };
    assert!(
        content.starts_with("tadoru new zone, form 3\nkind local_root\nid 4 root\n"),
        "{content}"
    );
}
