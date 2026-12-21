//! `zonemd` in `POST /api/zones`, in `PATCH /api/zones/{id}` and, as `zones.zonemd`, in
//! `PATCH /api/server`: a key of a secondary zone alone, with the words `off`, `verify` and
//! `require`. Each test reads the file that landed, or that nothing landed, and the read of the API
//! where it shows the value.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::{patch, post, send};
use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::{call, get};

/// The status and the body, as JSON where it reads.
async fn json_of(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// A server whose caller is an operator, with the primary `plain-test` and the secondary
/// `copy-test`.
fn operator() -> Served {
    served_with(Role::Operator, &[("copy-test", PLAIN_META)])
}

/// The text of `file` under the configuration root of `served`, where it is there.
fn file_of(served: &Served, file: &str) -> Option<String> {
    std::fs::read_to_string(served.manager.roots().config.path.join(file)).ok()
}

/// The `zone.toml` of zone `id`.
fn meta_of(served: &Served, id: &str) -> Option<String> {
    file_of(served, &format!("zones/{id}/zone.toml"))
}

/// A new secondary of `made.test` with `zonemd` set to `zonemd`.
fn secondary_body(zonemd: &Value) -> Value {
    json!({
        "id": "made-test",
        "name": "made.test",
        "kind": "secondary",
        "primaries": ["192.0.2.53"],
        "zonemd": zonemd,
    })
}

/// A secondary made with `zonemd` writes it after its primaries, and the read shows it. `null`
/// writes nothing, as a body with no key, and the read shows `null`. Break: the line of `zonemd`
/// left out of the new `zone.toml`.
#[tokio::test]
async fn a_secondary_is_made_with_its_zonemd() {
    for (zonemd, line, read) in [
        (json!("require"), "zonemd = \"require\"\n", json!("require")),
        (json!("off"), "zonemd = \"off\"\n", json!("off")),
        (Value::Null, "", Value::Null),
    ] {
        let served = operator();
        let router = served.router();
        let body = secondary_body(&zonemd).to_string();
        let (status, answer) = json_of(&router, post(&body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{zonemd}: {answer}");
        assert_eq!(
            meta_of(&served, "made-test"),
            Some(format!(
                "name = \"made.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n{line}"
            )),
            "{zonemd}"
        );
        let (status, row) = json_of(&router, get("/api/zones/made-test")).await;
        assert_eq!(status, StatusCode::OK, "{row}");
        let secondary = row["secondary"].as_object().unwrap();
        assert_eq!(secondary.get("zonemd"), Some(&read), "{zonemd}: {row}");
    }
}

/// `zonemd` on a primary, a learned stub, a static stub and a catalog zone is `422 invalid-zone`
/// with the setting `zonemd` and the words of a key of a secondary, whatever its word, and nothing
/// is written. Break: the key taken and dropped on another kind.
#[tokio::test]
async fn zonemd_on_another_kind_is_refused_with_its_setting() {
    let served = operator();
    let router = served.router();
    for (body, kind) in [
        (
            json!({"id": "made-test", "name": "made.test", "zonemd": "verify"}),
            "a primary zone",
        ),
        (
            json!({"id": "made-test", "name": "made.test", "kind": "stub", "primaries": ["192.0.2.53"], "zonemd": "off"}),
            "a stub zone",
        ),
        (
            json!({"id": "made-test", "name": "made.test", "kind": "stub", "servers": [{"name": "dc1.example"}], "zonemd": "require"}),
            "a stub zone",
        ),
        (
            json!({"id": "made-test", "name": "made.test", "kind": "catalog", "zonemd": "maybe"}),
            "a catalog zone",
        ),
    ] {
        let (status, answer) = json_of(&router, post(&body.to_string(), &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
        assert_eq!(answer["setting"], "zonemd", "{answer}");
        assert_eq!(
            answer["detail"],
            format!(
                "zonemd is a key of a secondary zone, and {kind} takes no copy, so it has no \
                 ZONEMD to check. Leave the key out, or set \"kind\": \"secondary\""
            ),
            "{body}"
        );
        assert_eq!(meta_of(&served, "made-test"), None, "{body}");
    }
}

/// A secondary with a word that is none of the three is `422 invalid-zone` with the setting
/// `zonemd`, and the case of a word counts. Nothing is written. Break: a word that does not read
/// taken as `verify`.
#[tokio::test]
async fn a_secondary_with_a_word_that_is_no_value_is_refused() {
    let served = operator();
    let router = served.router();
    for word in ["maybe", "Require", ""] {
        let body = secondary_body(&json!(word)).to_string();
        let (status, answer) = json_of(&router, post(&body, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{word}: {answer}");
        assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
        assert_eq!(answer["setting"], "zonemd", "{answer}");
        assert_eq!(
            answer["detail"],
            format!("zonemd is {word:?}, and the values are off, verify, require"),
            "{answer}"
        );
        assert_eq!(meta_of(&served, "made-test"), None, "{word}");
    }
    // A key of another kind is named before `zonemd`.
    let mut both = secondary_body(&json!("maybe"));
    both["servers"] = json!([{"name": "dc1.example"}]);
    let (_, answer) = json_of(&router, post(&both.to_string(), &[])).await;
    assert_eq!(answer["setting"], "servers", "{answer}");
}

/// A request with `zonemd` is form 5, with the word on a line of its own at the end, so two words
/// are two commands. `null` names the command of the request with no key, which keeps form 3.
/// Break: the line of the word left out of the text.
#[test]
fn a_request_with_zonemd_is_another_command() {
    let text = |body: &Value| {
        let asked: super::NewZone = serde_json::from_value(body.clone()).unwrap();
        match super::new_zone_identity(&asked) {
            config::Payload::CreateFile { content, .. } => content,
            other => panic!("{other:?}"),
        }
    };
    let base = "kind secondary\nid 9 made-test\nname 9 made.test\nno name_server\n\
                no addresses\nprimaries 1\nprimary 10 192.0.2.53\nno servers\n";
    assert_eq!(
        text(&secondary_body(&json!("require"))),
        format!("tadoru new zone, form 5\n{base}zonemd 7 require\n")
    );
    assert_ne!(
        text(&secondary_body(&json!("require"))),
        text(&secondary_body(&json!("off")))
    );
    let mut bare = secondary_body(&Value::Null);
    assert_eq!(text(&bare), format!("tadoru new zone, form 3\n{base}"));
    bare.as_object_mut().unwrap().remove("zonemd");
    assert_eq!(text(&bare), format!("tadoru new zone, form 3\n{base}"));
    let mut dated = secondary_body(&json!("verify"));
    dated["serial"] = json!("date");
    assert_eq!(
        text(&dated),
        format!("tadoru new zone, form 5\n{base}serial 4 date\nzonemd 6 verify\n")
    );
}

/// `PATCH` of `zonemd` on a primary, a learned stub and a catalog zone is refused by the applier
/// with the setting `zonemd`, and so is a word that is none of the three on a secondary. Each file
/// stays as it was. Break: the refusal of the key on a primary dropped in `config`.
#[tokio::test]
async fn patch_of_zonemd_on_another_kind_is_refused_with_its_setting() {
    let served = operator();
    let router = served.router();
    for (id, body) in [
        (
            "stub-test",
            json!({"id": "stub-test", "name": "stub.test", "kind": "stub", "primaries": ["192.0.2.53"]}),
        ),
        (
            "cat-test",
            json!({"id": "cat-test", "name": "cat.test", "kind": "catalog"}),
        ),
    ] {
        let (status, answer) = json_of(&router, post(&body.to_string(), &[])).await;
        assert_eq!(status, StatusCode::OK, "{id}: {answer}");
    }
    for (id, word) in [
        ("plain-test", "verify"),
        ("stub-test", "off"),
        ("cat-test", "require"),
        ("copy-test", "maybe"),
    ] {
        let before = meta_of(&served, id);
        let body = json!({ "zonemd": word }).to_string();
        let (status, answer) = json_of(&router, patch(id, &body, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
        assert_eq!(answer["setting"], "zonemd", "{id}: {answer}");
        assert_eq!(meta_of(&served, id), before, "{id}");
    }
}

/// `PATCH` of `zonemd` `require` on a secondary lands in its `zone.toml`, and the read shows it.
/// `null` takes the line out, and the read shows `null`, so the zone takes `zones.zonemd`. Break:
/// the read of `zonemd` from `[zones]` in place of the file.
#[tokio::test]
async fn patch_of_zonemd_on_a_secondary_shows_in_the_read() {
    let served = operator();
    let router = served.router();
    let (status, answer) =
        json_of(&router, patch("copy-test", r#"{"zonemd": "require"}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let meta = meta_of(&served, "copy-test").unwrap();
    assert!(meta.contains("zonemd = \"require\"\n"), "{meta}");
    let (status, row) = json_of(&router, get("/api/zones/copy-test")).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    assert_eq!(row["secondary"]["zonemd"], "require", "{row}");
    let (status, answer) = json_of(&router, patch("copy-test", r#"{"zonemd": null}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let meta = meta_of(&served, "copy-test").unwrap();
    assert!(!meta.contains("zonemd"), "{meta}");
    let (_, row) = json_of(&router, get("/api/zones/copy-test")).await;
    let secondary = row["secondary"].as_object().unwrap();
    assert_eq!(secondary.get("zonemd"), Some(&Value::Null), "{row}");
}

/// A `PATCH /api/server` of `body`.
fn server(body: &str) -> Request<Body> {
    send(
        "PATCH",
        "/api/server",
        &[("content-type", "application/json")],
        body,
    )
}

/// `zones.zonemd` of `PATCH /api/server` lands in `server.toml`, `GET /api/server` reads it, and
/// the secondary that names none takes it in force while its read keeps `zonemd` `null`. A word
/// that is none of the three is `422 invalid-configuration` with the setting `zones.zonemd`, and
/// the file stays. Break: `zones.zonemd` read as the value of `zonemd` of the secondary.
#[tokio::test]
async fn zones_zonemd_reads_and_writes_in_the_server_routes() {
    let served = operator();
    let router = served.router();
    let (status, answer) = json_of(&router, server(r#"{"zones.zonemd": "require"}"#)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = file_of(&served, "server.toml").unwrap();
    assert!(text.contains("zonemd = \"require\"\n"), "{text}");
    let (status, read) = json_of(&router, get("/api/server")).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["zones"]["zonemd"], "require", "{read}");
    let snapshot = served.manager.live().unwrap().snapshot();
    let in_force = served
        .manager
        .zones()
        .secondary(&snapshot, &crate::zone_secondary::tests::copy_id())
        .unwrap()
        .unwrap();
    assert_eq!(in_force.zonemd(), settings::zones::ZonemdPolicy::Require);
    let (_, row) = json_of(&router, get("/api/zones/copy-test")).await;
    assert_eq!(row["secondary"]["zonemd"], Value::Null, "{row}");
    for word in ["strict", "Verify"] {
        let before = file_of(&served, "server.toml");
        let body = json!({ "zones.zonemd": word }).to_string();
        let (status, answer) = json_of(&router, server(&body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{word}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
        assert_eq!(answer["setting"], "zones.zonemd", "{word}: {answer}");
        assert_eq!(file_of(&served, "server.toml"), before, "{word}");
    }
}
