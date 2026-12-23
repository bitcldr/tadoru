#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use crate::routes::*;
use axum::body::Body;
use tadoru_core::Role;

#[cfg(debug_assertions)]
use crate::routes::tests::wait_for_rows;
use crate::routes::tests::{call, get, patch, served, signed, with_unplaced_log};

/// One setting changed, and the rest of the file left alone. The comments are
/// what a program writing the whole file back would lose.
#[tokio::test]
async fn a_patch_changes_one_setting_and_keeps_the_comments() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("max_retries = 6"), "{text}");
    assert!(text.contains("#: server.toml"), "the comments went: {text}");
}

/// A setting the server cannot use is a problem document naming the field, not
/// a bare 400. A web interface has to know which field to put the message
/// next to.
#[tokio::test]
async fn a_value_the_server_refuses_names_the_setting() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":900}"#)).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["setting"], "max_retries");
    assert!(
        problem["detail"].as_str().unwrap().contains("0 to 10"),
        "{body}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "a refused change became a revision"
    );
}

/// A negative number for a whole-number setting is refused by its type, and the refusal names the
/// setting, through `PATCH` and through `PUT` alike, with the line of `max_retries` in the merged
/// file and the fixed words of a decode, which repeat no part of the value. Nothing becomes a
/// revision. Break: the setting dropped from
/// the parse refusal, a refusal of `PATCH` with no line, or only `PATCH` naming it.
#[tokio::test]
async fn a_negative_number_names_its_setting_on_both_routes() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":-1}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let by_patch: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(by_patch["setting"], "max_retries", "{body}");
    // The line of `max_retries` in the merged file: the commented default is written in place.
    let before = server_text(&manager);
    let at = before
        .lines()
        .position(|line| line == "# max_retries = 2")
        .expect("the file shows the default of max_retries")
        + 1;
    assert_eq!(by_patch["line"], at, "{body}");
    // The fixed words of a decode: the kind of the fault, and no part of the value.
    assert_eq!(
        by_patch["detail"],
        "is outside what it takes: a whole number from 0 to 4294967295. This error repeats no \
         part of the value",
        "{body}"
    );

    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .body(Body::from(before.replacen(
            "# max_retries = 2",
            "max_retries = -1",
            1,
        )))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let by_put: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(by_put["setting"], "max_retries", "{body}");
    assert_eq!(by_put["line"], by_patch["line"], "{body}");
    assert_eq!(by_put["detail"], by_patch["detail"], "{body}");

    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .body(Body::from("[zones]\ndefault_ttl = -1\n"))
        .unwrap();
    let (_, body) = call(&router, request).await;
    let table: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(table["setting"], "zones.default_ttl", "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A `PUT` is the file's text, and it replaces the whole file. So what the
/// body leaves out goes back to the default, comments included. That is the
/// difference from `PATCH`, and it is why a client that means to change one
/// setting uses the other one.
#[tokio::test]
async fn a_put_replaces_the_whole_file() {
    let (_dir, router, manager) = served();
    call(&router, patch(r#"{"max_retries":9}"#)).await;

    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .header("content-type", "text/plain")
        .body(Body::from("latency_alpha = 30\n"))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("latency_alpha = 30"), "{text}");
    assert!(
        !text.contains("max_retries"),
        "the replaced setting stayed: {text}"
    );
}

/// Text that is not a config file is refused with the line, which is the part
/// a person needs to fix it.
#[tokio::test]
async fn a_put_of_text_that_is_not_a_config_file_is_refused() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .body(Body::from("this is not TOML at all"))
        .unwrap();
    let (status, body) = call(&router, request).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(problem["line"].is_number(), "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// `name` of `node.toml` has no default in the file, so a read answers null for it, as for
/// `root_hints`. A write through the command path names the node, and a name that breaks the
/// rule is refused with the setting named.
#[tokio::test]
async fn the_name_of_the_node_reads_null_until_a_write_names_it() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.info = Some(std::sync::Arc::new(crate::info::Process {
        version: "0.1.0",
        build: None,
        started: crate::info::Started::now(),
        host_name: Some("host-a".to_owned()),
        update: None,
    }));
    let router = crate::testing::router(state, crate::Door::Socket);
    let node = |body: &str| {
        signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let (status, body) = call(&router, get("/api/node")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read.get("name"), Some(&serde_json::Value::Null), "{body}");

    let (status, body) = call(&router, node(r#"{"name": "dns 1"}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("is not a name of a node"), "{body}");
    let (_, body) = call(&router, get("/api/info")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["node"], "host-a", "{body}");

    let (status, body) = call(&router, node(r#"{"name": "dns1"}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&router, get("/api/node")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["name"], "dns1", "{body}");
    let (_, body) = call(&router, get("/api/info")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["node"], "dns1", "{body}");
}

/// Turning the names off while the log has no place yet still says that the log may carry them,
/// with no count: the count is not known, which is not zero. Break: `Starting` counted as zero,
/// and the row is missing.
#[tokio::test]
async fn turning_names_off_while_the_log_opens_reports_an_unknown_count() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let telemetry = with_unplaced_log(&mut state);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still.len(), 1, "{body}");
    assert_eq!(still[0]["column"], "name");
    assert!(still[0].get("rows").is_none(), "{body}");
    drop((telemetry, writer));
}

/// Turning a privacy setting off says how many rows still carry the value, and
/// how to clear them. The setting alone does not erase the past.
#[cfg(debug_assertions)]
#[tokio::test]
async fn turning_a_setting_off_says_what_is_still_there() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still.len(), 1, "{body}");
    assert_eq!(still[0]["column"], "name");
    assert_eq!(still[0]["rows"], 2);
    assert!(
        still[0]["clear_with"]
            .as_str()
            .unwrap_or_default()
            .contains("redact"),
        "{body}"
    );

    // A change that turns nothing off says nothing.
    let (_, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(applied.get("still_stored").is_none(), "{body}");
    drop(writer);
}

/// A body that is not an object of settings is refused before anything is
/// submitted.
#[tokio::test]
async fn a_body_that_is_not_settings_is_refused() {
    let (_dir, router, manager) = served();
    for body in [
        "[1,2,3]",
        "{}",
        "not json at all",
        r#"{"forwarders":{"a":1}}"#,
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{body} was accepted: {answer}"
        );
    }
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// The text of `server.toml` in the revision that runs.
fn server_text(manager: &config::ConfigManager) -> String {
    let revision = manager.generations().current().unwrap().unwrap();
    String::from_utf8_lossy(&manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0)
        .into_owned()
}

/// `null` takes a setting out of `server.toml`, a key of `[zones]` too, and puts back the
/// commented line of the default file where the setting was, with the prose above it. The read
/// then gives the default, and the header of `[zones]` stays. A second `null` finds nothing to
/// take out and spends no revision. A setting with no default, `root_hints`, goes, and the
/// read gives `null`: the default file documents it in prose alone, so no line comes back.
#[tokio::test]
async fn a_null_puts_the_default_back_with_its_commented_line() {
    let (_dir, router, manager) = served();
    let shipped = server_text(&manager);
    let set = r#"{"max_retries": 4, "zones.retry": 60, "root_hints": ["192.0.2.53"]}"#;
    let (status, body) = call(&router, patch(set)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unset = r#"{"max_retries": null, "zones.retry": null, "root_hints": null}"#;
    let (status, body) = call(&router, patch(unset)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let revision = manager.generations().current().unwrap();
    let text = server_text(&manager);
    assert_eq!(text, shipped.replace("\n# [zones]\n", "\n[zones]\n"));
    assert!(
        text.contains("#: Between 0 and 10.\n\n# max_retries = 2\n"),
        "{text}"
    );
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["max_retries"], 2, "{body}");
    assert_eq!(read["zones"]["retry"], 900, "{body}");
    assert!(read["root_hints"].is_null(), "{body}");
    let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A `null` beside comments that do not read as TOML once the `#` is off takes the setting
/// out and keeps both comments, and the read gives the default. The comments of a valid file
/// that a `PUT` took, `# max_retries = =` and `# max_retries.a = 1`, panicked the edit of this
/// `PATCH` in `toml_edit` 0.23.10, and the answer was a 500 (`settings::toml_text`).
#[tokio::test]
async fn a_null_beside_comments_that_do_not_read_puts_the_default_back() {
    let (_dir, router, manager) = served();
    let comments = "# max_retries = =\n# max_retries.a = 1\n";
    put_server(&router, &format!("max_retries = 3\n{comments}")).await;
    let held = manager.generations().current().unwrap().unwrap();
    let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(server_text(&manager), comments);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(held.value() + 1))
    );
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["max_retries"], 2, "{body}");
}

/// A `null` and a value in one body are one revision, and a refusal of either leaves both
/// undone. A `null` of a key that `server.toml` cannot hold is the 422 of an unknown key, a
/// `null` of `zones` is a 422 whether the file holds it or not, and a `null`
/// inside an array is a 400 that names it.
#[tokio::test]
async fn a_null_and_a_value_are_one_revision() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"minimum_ttl": 60}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = manager.generations().current().unwrap();
    let held = server_text(&manager);
    for (body, refused) in [
        (
            r#"{"max_retries": 99, "minimum_ttl": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"max_retries": 4, "nosuch": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"forwarders": ["192.0.2.1", null]}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, refused, "{body}: {answer}");
    }
    let (_, answer) = call(&router, patch(r#"{"forwarders": ["192.0.2.1", null]}"#)).await;
    assert!(answer.contains("holds null"), "{answer}");
    // A table of the file is refused whole, also where the file does not hold it.
    let (status, answer) = call(&router, patch(r#"{"zones": null}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("is a table"), "{answer}");
    let (_, answer) = call(&router, patch(r#"{"nosuch": null}"#)).await;
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["setting"], "nosuch", "{answer}");
    assert!(answer.contains("unknown field"), "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), before);
    let (status, body) = call(&router, patch(r#"{"max_retries": 4, "minimum_ttl": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let revision = manager.generations().current().unwrap();
    assert_eq!(
        applied["revision"].as_u64(),
        revision.map(Revision::value),
        "{body}"
    );
    let text = server_text(&manager);
    // Both changes in the one revision after the one that held `minimum_ttl = 60`.
    assert_eq!(
        text,
        held.replace("\nminimum_ttl = 60\n", "\n# minimum_ttl = 0\n")
            .replace("\n# max_retries = 2\n", "\nmax_retries = 4\n")
    );
}

/// A `PUT` of `server.toml` with this text, which must apply.
async fn put_server(router: &Router, text: &str) {
    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .header("content-type", "text/plain")
        .body(Body::from(text.to_string()))
        .unwrap();
    let (status, body) = call(router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A list of forwards replaces the `[[forward]]` blocks of `server.toml`. The list that the
/// read gave, with each default filled in, keeps the bytes and spends no revision. A new list
/// writes blocks with `suffix` first and no line for a key at its default, keeps the comment
/// above each block by place as the count stays and shrinks, and reads back as sent. With a
/// scalar, it is one revision. An empty list and `null` take every block out.
#[tokio::test]
async fn a_list_of_forwards_replaces_the_blocks() {
    let (_dir, router, manager) = served();
    let text = "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"a.lan\"\n# in a\n\
                    to = [\"192.0.2.1\"]\n\n# second\n[[forward]]\nsuffix = \"b.lan\"\n\
                    to = [\"192.0.2.2\"] # in b\n";
    put_server(&router, text).await;
    let held = server_text(&manager);
    let revision = manager.generations().current().unwrap();
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["forward"][0]["dnssec"], "validate", "{body}");
    let same = serde_json::json!({ "forward": read["forward"] }).to_string();
    let (status, answer) = call(&router, patch(&same)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);

    let two = r#"{"forward": [{"to": ["192.0.2.3"], "dnssec": "validate", "suffix": "c.lan"},
                                  {"suffix": "d.lan", "to": ["192.0.2.4"], "dnssec": "insecure"}]}"#;
    let (status, answer) = call(&router, patch(two)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        server_text(&manager),
        "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.4\"]\ndnssec = \"insecure\"\n"
    );
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["forward"][0]["suffix"], "c.lan.", "{body}");
    assert_eq!(read["forward"][1]["dnssec"], "insecure", "{body}");

    let one = r#"{"max_retries": 5, "forward": [{"suffix": "e.lan", "to": ["192.0.2.5"]}]}"#;
    let before = manager.generations().current().unwrap().unwrap();
    let (status, answer) = call(&router, patch(one)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(before.value() + 1))
    );
    assert_eq!(
        server_text(&manager),
        "max_retries = 5\n\n# first\n[[forward]]\nsuffix = \"e.lan\"\nto = [\"192.0.2.5\"]\n"
    );
    for empty in [r#"{"forward": []}"#, r#"{"forward": null}"#] {
        let (status, answer) = call(&router, patch(one)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let (status, answer) = call(&router, patch(empty)).await;
        assert_eq!(status, StatusCode::OK, "{empty}: {answer}");
        let text = server_text(&manager);
        assert_eq!(text, "max_retries = 5\n\n# first\n", "{empty}");
    }
}

/// A list of negative trust anchors that the read gave goes back as no change, though the read
/// spells `until` in UTC as a string and the file wrote it as a TOML date. A new `until` more
/// than 7 days ahead is a 422, and the file stays.
#[tokio::test]
async fn a_list_of_anchors_read_back_is_no_change() {
    let (_dir, router, manager) = served();
    let ahead = |days: u64| {
        let at = std::time::SystemTime::now() + std::time::Duration::from_secs(days * 86_400);
        file_io::moment::to_datetime(at).to_string()
    };
    let text = format!(
        "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\nuntil = {}\n",
        ahead(1)
    );
    put_server(&router, &text).await;
    let held = server_text(&manager);
    let revision = manager.generations().current().unwrap();
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        read["negative_trust_anchor"][0]["suffix"], "broken.example.",
        "{body}"
    );
    let same = serde_json::json!({ "negative_trust_anchor": read["negative_trust_anchor"] });
    let (status, answer) = call(&router, patch(&same.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);
    let far = serde_json::json!({ "negative_trust_anchor":
            [{"suffix": "broken.example", "until": ahead(8)}] });
    let (status, answer) = call(&router, patch(&far.to_string())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("7 days"), "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A list of objects is refused where the file cannot take it, and refused whole: an unknown
/// key of an entry is a 422 that names `forward`, a nested object and a list that mixes objects
/// with values are a 400, 33 forwards are a 422, and a list of objects for `rebind_allow` is a
/// 400. A bad entry beside a scalar leaves both undone, and no revision is spent.
#[tokio::test]
async fn a_bad_list_of_forwards_is_refused_whole() {
    let (_dir, router, manager) = served();
    let held = server_text(&manager);
    let before = manager.generations().current().unwrap();
    let many: Vec<serde_json::Value> = (0..33)
        .map(|at| serde_json::json!({"suffix": format!("s{at}.lan"), "to": ["192.0.2.1"]}))
        .collect();
    let many = serde_json::json!({ "forward": many }).to_string();
    for (body, refused) in [
        (
            r#"{"max_retries": 5, "forward": [{"suffix": "a.lan", "to": ["192.0.2.1"], "nosuch": 1}]}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, 3]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (many.as_str(), StatusCode::UNPROCESSABLE_ENTITY),
        (
            r#"{"rebind_allow": [{"suffix": "a.lan"}]}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, refused, "{body}: {answer}");
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            assert!(answer.contains("forward"), "{answer}");
        }
    }
    let (_, answer) = call(&router, patch(r#"{"rebind_allow": [{"a": 1}]}"#)).await;
    assert!(answer.contains("takes no tables"), "{answer}");
    // A key of an entry is named by its place, and a null inside its list says so.
    for (body, said) in [
        (
            r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, {"suffix": "b.lan", "to": ["192.0.2.1", null]}]}"#,
            "forward[1].to holds null in its list",
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
            "forward[0].to was sent as a value this body cannot carry",
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": [18446744073709551615]}]}"#,
            "forward[0].to was sent as a value this body cannot carry",
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(answer.contains(said), "{body}: {answer}");
    }
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// A body that names one member twice in one object, at the top or inside an entry of a list, or
/// two names that read as one setting, is a 400 on every file, and nothing is written. The read of
/// JSON keeps the last copy alone, so the change that runs would not be the one that was sent.
/// Breaks: `repeated_member` and `one_setting_twice` that never refuse. Control: the setting
/// named once.
#[tokio::test]
async fn a_member_or_a_setting_named_twice_is_refused() {
    let (_dir, router, manager) = served();
    let held = server_text(&manager);
    let before = manager.generations().current().unwrap();
    for (body, words) in [
        (
            r#"{"max_retries": 5, "max_retries": 6}"#,
            "names max_retries twice",
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "suffix": "b.lan", "to": ["192.0.2.1"]}]}"#,
            "names suffix twice",
        ),
        (
            r#"{"max_retries": 5, "'max_retries'": 6}"#,
            "name the same setting",
        ),
        (
            r#"{"zones.retry": 60, "\"zones\".retry": 90}"#,
            "name the same setting",
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(answer.contains(words), "{body}: {answer}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
    assert_eq!(server_text(&manager), held);
    let (status, answer) = call(&router, patch(r#"{"max_retries": 6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
