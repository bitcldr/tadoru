//! The entries of the zones that take the default of `query_from` in the answers of a check and of
//! a save: `zone_reach_default` and `zone_reach_uncovered`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;
use tower::ServiceExt as _;

/// A served state of an administrator on the socket door, its router and its manager.
fn served() -> (tempfile::TempDir, axum::Router, Arc<config::ConfigManager>) {
    let (dir, state, manager, _token, writer) =
        crate::testing::served_holding(Role::Admin, Arc::default());
    drop(writer);
    let router = crate::testing::router(state, crate::Door::Socket);
    (dir, router, manager)
}

const JSON: (&str, &str) = ("content-type", "application/json");
const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

/// The status and the JSON body of `method` on `uri` with the test token, `headers` and `body`.
async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}"));
    (status, value)
}

/// Make the primary zones of `ids` by hand, each with `extra` in its `zone.toml`.
fn zones(manager: &config::ConfigManager, name: &str, ids: &[String], extra: &str) {
    let files: Vec<config::Payload> = ids
        .iter()
        .flat_map(|id| {
            [
                config::Payload::CreateFile {
                    path: format!("zones/{id}/zone.toml").into(),
                    content: format!("name = \"{id}.example\"\n{extra}"),
                },
                config::Payload::CreateFile {
                    path: format!("zones/{id}/records.zone").into(),
                    content: format!(
                        "$TTL 300\n@ IN SOA ns.{id}.example. admin.{id}.example. ( 1 3600 600 \
                         604800 300 )\n@ IN NS ns.{id}.example.\nns IN A 192.0.2.2\n"
                    ),
                },
            ]
        })
        .collect();
    manager
        .submit(
            config::Command {
                id: tadoru_core::CommandId::new(name).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(1000),
        )
        .unwrap();
}

/// The codes of the warnings of `answer`.
fn codes(answer: &Value) -> Vec<String> {
    answer["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| warning["code"].as_str().unwrap().to_owned())
        .collect()
}

/// The entry `zone_reach_default`.
fn reach_default() -> Value {
    json!({
        "file": "server.toml",
        "code": "zone_reach_default",
        "detail": settings::zone_reach::DEFAULT_WORDS,
    })
}

/// The list of a zone of its own, so that the zone does not take the default.
const OWN: &str = "query_from = [\"0.0.0.0/0\"]\n";

/// A check that takes the list of a zone out, while `[zones]` writes none, puts one more zone on
/// the default: it answers one `zone_reach_default`, about `server.toml`, in the words of the info
/// line, and its `PATCH` answers the same. Break: count the zones before from the configuration of
/// the check.
#[tokio::test]
async fn a_check_that_puts_a_zone_on_the_default_answers_the_entry() {
    let (_dir, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")], OWN);
    let body = r#"{"query_from": null}"#;
    let (status, check) = call(&router, "POST", "/api/zones/home/check", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["warnings"], json!([reach_default()]), "{check}");
    let (status, save) = call(&router, "PATCH", "/api/zones/home", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save["warnings"], check["warnings"], "{save}");
}

/// `POST /api/zones` that makes a zone with no `query_from`, while `[zones]` writes none, answers
/// `zone_reach_default`. Break: leave the entries out of the kept list of a revision.
#[tokio::test]
async fn a_new_zone_on_the_default_answers_the_entry() {
    let (_dir, router, _manager) = served();
    let (status, made) = call(
        &router,
        "POST",
        "/api/zones",
        &[JSON],
        r#"{"id": "home", "name": "home.example", "name_server": "ns.example.net"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    assert_eq!(codes(&made), ["zone_reach_default"], "{made}");
}

/// A check that passes and keeps the zones as they are answers no `zone_reach_default`, though a
/// zone takes the default, and the save of the same text answers the same list. Breaks: give the
/// entry wherever a zone takes the default, or keep the entries of a publish built with no revision
/// before, which gives the save an entry that its check has not.
#[tokio::test]
async fn a_check_and_a_save_that_keep_the_zones_answer_no_entry() {
    let (_dir, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")], "");
    let text = "max_retries = 4\n";
    let (status, check) = call(&router, "POST", "/api/server/check", &[TEXT], text).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["unchanged"], false, "{check}");
    assert_eq!(check["warnings"], json!([]), "{check}");
    let (status, save) = call(&router, "PUT", "/api/server", &[TEXT], text).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save["warnings"], check["warnings"], "{save}");
}

/// A node whose `allow_recursion` names `203.0.113.0/24`, with one zone on the default, answers one
/// `zone_reach_uncovered` for that network, about `node.toml`, in the words of the warning of the
/// log. With every zone on a list of its own, it answers none. Break: drop the condition that a
/// zone takes the default.
#[tokio::test]
async fn a_network_that_the_default_leaves_out_answers_its_entry() {
    let body = r#"{"allow_recursion": ["192.168.1.0/24", "203.0.113.0/24"]}"#;
    let (_dir, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")], "");
    let (status, check) = call(&router, "POST", "/api/node/check", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    let net = dns_proto::IpNet::parse("203.0.113.0/24").unwrap();
    assert_eq!(
        check["warnings"],
        json!([{
            "file": "node.toml",
            "code": "zone_reach_uncovered",
            "detail": settings::zone_reach::uncovered_words("allow_recursion", &net),
        }]),
        "{check}"
    );
    let (_dir, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")], OWN);
    let (status, check) = call(&router, "POST", "/api/node/check", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["warnings"], json!([]), "{check}");
}

/// A `[zones]` that writes the default list counts no zone in an answer: from a `[zones]` that
/// writes the world, a check that writes the default list answers no `zone_reach_default` and no
/// `zone_reach_uncovered`, though the node names a network that the default leaves out. Break:
/// count the zones by the list in force in place of the written flag.
#[tokio::test]
async fn a_written_default_list_answers_no_entry() {
    let (_dir, router, manager) = served();
    let world = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let (status, save) = call(&router, "PUT", "/api/server", &[TEXT], world).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    let routed = r#"{"allow_recursion": ["203.0.113.0/24"]}"#;
    let (status, save) = call(&router, "PATCH", "/api/node", &[JSON], routed).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    zones(&manager, "zones", &[String::from("home")], "");
    let written = "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \
                   \"172.16.0.0/12\", \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \
                   \"fc00::/7\"]\n";
    let (status, check) = call(&router, "POST", "/api/server/check", &[TEXT], written).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["unchanged"], false, "{check}");
    assert!(
        !codes(&check)
            .iter()
            .any(|code| code.starts_with("zone_reach")),
        "{check}"
    );
}

/// On 70 zones on the default with open rules of transfers, a check of a node that names a network
/// that the default leaves out and that is an open resolver answers 64 warnings, `more`, then
/// `zone_reach_uncovered`, then `exposure_open_recursion`. Breaks: put the entries inside the cap,
/// or after the exposures.
#[tokio::test]
async fn the_entries_come_after_the_cap_and_before_the_exposures() {
    let (_dir, router, manager) = served();
    let ids: Vec<String> = (0..70).map(|at| format!("z{at:02}")).collect();
    zones(&manager, "zones", &ids, "");
    let open = "[[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n";
    let (status, save) = call(&router, "PUT", "/api/server", &[TEXT], open).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    let resolver = r#"{"listen": ["1.2.3.4:53"], "allow_recursion": ["0.0.0.0/0"]}"#;
    let (status, check) = call(&router, "POST", "/api/node/check", &[JSON], resolver).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    let codes = codes(&check);
    assert_eq!(codes.len(), 67, "{check}");
    assert!(
        codes[..64].iter().all(|code| code.starts_with("transfer_")),
        "{check}"
    );
    assert_eq!(
        codes[64..],
        ["more", "zone_reach_uncovered", "exposure_open_recursion"],
        "{check}"
    );
}
