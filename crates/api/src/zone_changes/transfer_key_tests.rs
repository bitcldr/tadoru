//! The condition `key` of the rules of zone transfers through the routes: `PATCH` of
//! `transfer.allow` and of `zones.transfer.allow`, and the rows of `GET /api/zones/{id}` and
//! `GET /api/server`.

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::{files_of, patch, send, written};
use crate::zones::tests::{call, four_zones_as, get};

/// A `PATCH /api/server` of `body`.
fn server(body: &str) -> axum::http::Request<axum::body::Body> {
    send(
        "PATCH",
        "/api/server",
        &[("content-type", "application/json")],
        body,
    )
}

/// The revision that runs.
fn revision(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// `path` read through `router`, as JSON.
async fn read(router: &axum::Router, path: &str) -> serde_json::Value {
    let (status, _, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// A rule of a key alone and a rule of both go into the file of a zone and of `[zones]` as blocks.
/// The zone row answers `key` and leaves `from` out of the rule of a key alone. `GET /api/server`
/// answers `null` for the condition that a rule leaves out, as every member of the raw schema
/// there. Sent back, the read changes nothing. Breaks: `key` missing from the rules of a block,
/// and a row that writes `from: []`.
#[tokio::test]
async fn a_rule_of_a_key_goes_into_both_files_and_reads_back() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let rules =
        r#"[{"key": ["XFR.example.com."]}, {"from": ["198.51.100.0/28"], "key": ["b.example"]}]"#;
    let (status, _, answer) = call(
        &router,
        patch(
            "static-zone",
            &format!(r#"{{"transfer.allow": {rules}}}"#),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (text, _) = files_of(&manager, "static-zone");
    let text = text.unwrap();
    assert!(
        text.contains("[[transfer.allow]]\nkey = [\"XFR.example.com.\"]\n"),
        "{text}"
    );
    let row = read(&router, "/api/zones/static-zone").await;
    assert_eq!(
        row["replication"]["transfer"]["allow"],
        serde_json::json!([
            {"key": ["xfr.example.com"], "encrypted": false},
            {"from": ["198.51.100.0/28"], "key": ["b.example"], "encrypted": false},
        ]),
        "{row}"
    );
    let before = revision(&manager);
    let sent = serde_json::json!({"transfer.allow": row["replication"]["transfer"]["allow"]});
    let (status, _, answer) = call(&router, patch("static-zone", &sent.to_string(), &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );

    let (status, _, answer) = call(
        &router,
        server(&format!(r#"{{"zones.transfer.allow": {rules}}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let read_server = read(&router, "/api/server").await;
    assert_eq!(
        read_server["zones"]["transfer"]["allow"],
        serde_json::json!([
            {"from": null, "key": ["xfr.example.com"], "encrypted": false,
             "client_certificate": null},
            {"from": ["198.51.100.0/28"], "key": ["b.example"], "encrypted": false,
             "client_certificate": null},
        ]),
        "{read_server}"
    );
}

/// A name that does not read is 422 on both routes, at the place of the name in its list, and
/// nothing is written. A rule with neither condition is 422 at the rule. Control: the same list
/// with a good name is written.
#[tokio::test]
async fn a_bad_key_name_is_refused_at_its_place_on_both_routes() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    for (route, name) in [
        ("server", "zones.transfer.allow"),
        ("zone", "transfer.allow"),
    ] {
        for (list, place, words) in [
            (
                r#"[{"key": ["xfr.example.com", "."]}]"#,
                "[0].key[1]",
                "a key name cannot be the root",
            ),
            (
                r#"[{"from": ["192.0.2.53"]}, {}]"#,
                "[1]",
                "names no network, no key and no pin",
            ),
        ] {
            let before = revision(&manager);
            let body = format!(r#"{{"{name}": {list}}}"#);
            let request = match route {
                "server" => server(&body),
                _ => patch("static-zone", &body, &[]),
            };
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{route}: {answer}"
            );
            let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(problem["setting"], format!("{name}{place}"), "{answer}");
            assert!(
                problem["detail"].as_str().unwrap().contains(words),
                "{answer}"
            );
            assert_eq!(revision(&manager), before, "{route}");
        }
        let body = format!(r#"{{"{name}": [{{"key": ["xfr.example.com"]}}]}}"#);
        let request = match route {
            "server" => server(&body),
            _ => patch("static-zone", &body, &[]),
        };
        let (status, _, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "the control on {route}: {answer}");
    }
}

/// A viewer reads the key names of the rules as an operator does, on the row of a zone and on
/// `GET /api/server`: the names are not secret, as the networks of `from` are not. Break: `key`
/// left out of the rows of a viewer.
#[tokio::test]
async fn a_viewer_reads_the_same_rules_as_an_operator() {
    let zone = "name = \"static.test\"\nkind = \"primary\"\n\n[[transfer.allow]]\n\
                key = [\"xfr.example.com\"]\n";
    let server = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\nkey = [\"xfr.example.com\"]\n";
    let mut rows = Vec::new();
    for role in [Role::Operator, Role::Viewer] {
        let (_dir, router, manager) = four_zones_as(role);
        written(&manager, "zone", "zones/static-zone/zone.toml", zone);
        written(&manager, "server", "server.toml", server);
        let zone_row = read(&router, "/api/zones/static-zone").await;
        let server_row = read(&router, "/api/server").await;
        rows.push((
            zone_row["replication"]["transfer"].clone(),
            server_row["zones"]["transfer"].clone(),
        ));
    }
    assert_eq!(rows[0], rows[1]);
    assert_eq!(
        rows[1].0,
        serde_json::json!({"allow": [{"key": ["xfr.example.com"], "encrypted": false}]})
    );
    assert_eq!(
        rows[1].1["allow"][0]["key"],
        serde_json::json!(["xfr.example.com"])
    );
}
