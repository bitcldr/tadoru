//! The filter `name` and `type` of `GET /api/zones/{id}/records`: the owner and the type of a
//! line, the cursor over the filtered lines, the refusals that name their parameter, and the
//! lines that `;off` turns off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::http::StatusCode;
use serde_json::Value;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{call, four_zones_as, get};

/// A server with the zone `filter-zone` at `filter.test`: `www` with two A lines, one AAAA line and
/// one AAAA line that `;off` turns off, `mail` with one A line, `alias` with one ANAME line, and
/// `bulk` with 1500 A lines.
fn served() -> (tempfile::TempDir, Router) {
    let (dir, router, manager) = four_zones_as(Role::Viewer);
    let mut records = String::from(
        "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n\
         www IN A 192.0.2.8\nwww IN A 192.0.2.9\nwww IN AAAA 2001:db8::8\n\
         ;off www IN AAAA 2001:db8::9\nmail IN A 192.0.2.25\nalias IN ANAME www\n",
    );
    for n in 0..1500 {
        records.push_str(&format!("bulk IN A 10.1.{}.{}\n", n / 250, n % 250 + 1));
    }
    let files = vec![
        config::Payload::CreateFile {
            path: "zones/filter-zone/zone.toml".into(),
            content: "name = \"filter.test\"\nkind = \"primary\"\n".into(),
        },
        config::Payload::CreateFile {
            path: "zones/filter-zone/records.zone".into(),
            content: records,
        },
    ];
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("filter-zone").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(700),
        )
        .unwrap();
    (dir, router)
}

/// The status and the body of `GET /api/zones/filter-zone/records` with `query`.
async fn page(router: &Router, query: &str) -> (StatusCode, Value) {
    let (status, _, body) = call(
        router,
        get(&format!("/api/zones/filter-zone/records?{query}")),
    )
    .await;
    (
        status,
        serde_json::from_str(&body).unwrap_or(Value::String(body)),
    )
}

/// The lines of a page that answered 200, as text.
async fn lines(router: &Router, query: &str) -> Vec<String> {
    let (status, body) = page(router, query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["record"].as_str().unwrap().to_owned())
        .collect()
}

/// `name=www`, `name=www.filter.test.`, `name=WWW` and the name in capitals give the same lines,
/// and they are the lines of `www` alone. Break: a compare of text, or a filter that is not read.
#[tokio::test]
async fn a_name_is_relative_or_absolute_in_any_case() {
    let (_dir, router) = served();
    let www = lines(&router, "name=www").await;
    assert_eq!(www.len(), 4, "{www:?}");
    assert!(
        www.iter().all(|line| line.starts_with("www.filter.test.")),
        "{www:?}"
    );
    for query in ["name=www.filter.test.", "name=WWW", "name=WWW.Filter.TEST."] {
        assert_eq!(lines(&router, query).await, www, "{query}");
    }
    let apex = lines(&router, "name=@").await;
    assert_eq!(apex, lines(&router, "name=filter.test.").await);
    assert_eq!(apex.len(), 2, "{apex:?}");
    assert_ne!(lines(&router, "name=mail").await, www);
}

/// `type=aaaa` and `type=TYPE28` give the AAAA lines, the served one and the one that `;off` turns
/// off. Break: a type read as text.
#[tokio::test]
async fn a_type_is_a_mnemonic_or_the_generic_form_in_any_case() {
    let (_dir, router) = served();
    let aaaa = lines(&router, "type=AAAA").await;
    assert_eq!(aaaa.len(), 2, "{aaaa:?}");
    assert!(aaaa.iter().all(|line| line.contains(" AAAA ")), "{aaaa:?}");
    for query in ["type=aaaa", "type=TYPE28", "type=type28"] {
        assert_eq!(lines(&router, query).await, aaaa, "{query}");
    }
}

/// An ANAME line is the type `ANAME`: `type=ANAME` and `name=alias` give it, and `type=A` does not,
/// though an ANAME stands for the A and AAAA of its target. Break: `holds` maps an ANAME line to
/// the type A.
#[tokio::test]
async fn an_aname_line_is_the_type_aname() {
    let (_dir, router) = served();
    let aname = lines(&router, "type=aname").await;
    assert_eq!(aname.len(), 1, "{aname:?}");
    assert!(aname[0].starts_with("alias.filter.test."), "{aname:?}");
    assert!(aname[0].contains(" ANAME "), "{aname:?}");
    assert_eq!(lines(&router, "name=alias&type=ANAME").await, aname);
    assert_eq!(lines(&router, "name=alias").await, aname);
    assert!(lines(&router, "name=alias&type=A").await.is_empty());
    assert!(
        lines(&router, "type=A")
            .await
            .iter()
            .all(|line| !line.contains("ANAME"))
    );
}

/// Both parameters give the lines that match both, and the line that `;off` turns off matches its
/// name and its type. Break: a filter that reads one parameter, or one that hides a line turned off.
#[tokio::test]
async fn both_parameters_must_match_and_a_line_turned_off_matches() {
    let (_dir, router) = served();
    let (status, body) = page(&router, "name=www&type=AAAA").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found: Vec<(String, bool)> = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| {
            (
                line["record"].as_str().unwrap().to_owned(),
                line["off"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().any(|(_, off)| *off), "{found:?}");
    assert!(found.iter().any(|(_, off)| !*off), "{found:?}");
    assert_eq!(lines(&router, "name=mail&type=AAAA").await.len(), 0);
    assert_eq!(lines(&router, "name=www&type=A").await.len(), 2);
}

/// A filter of 1500 lines gives 1000, then 500 with `from=1000`, the same filter and `version`,
/// and `next` counts the filtered lines. Break: a cursor that counts the lines of the whole zone.
#[tokio::test]
async fn the_cursor_counts_the_filtered_lines() {
    let (_dir, router) = served();
    let (status, first) = page(&router, "name=bulk&type=A").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["records"].as_array().unwrap().len(), 1000);
    assert_eq!(first["next"], 1000, "{first}");
    let version = first["version"].as_str().unwrap();
    let (status, second) = page(
        &router,
        &format!("name=bulk&type=A&from=1000&version={version}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["records"].as_array().unwrap().len(), 500, "{second}");
    assert!(second.get("next").is_none(), "{second}");
    assert!(
        second["records"][0]["record"]
            .as_str()
            .unwrap()
            .starts_with("bulk.filter.test.")
    );
    // A filter that holds one line sits inside one page whatever the size of the zone.
    let (_, small) = page(&router, "name=mail").await;
    assert_eq!(small["records"].as_array().unwrap().len(), 1, "{small}");
    assert!(small.get("next").is_none(), "{small}");
}

/// A name outside the zone, a name that does not read and a type that does not read are each a 400
/// that names its parameter in `setting`, and a name inside the zone that holds no line is an empty
/// page. Break: a silent empty page.
#[tokio::test]
async fn a_filter_that_does_not_read_names_its_parameter() {
    let (_dir, router) = served();
    for (query, setting) in [
        ("name=other.example.", "name"),
        ("name=a..b", "name"),
        ("name=", "name"),
        ("type=NOPE", "type"),
        ("type=", "type"),
        ("type=TYPE+1", "type"),
        ("name=www&type=NOPE", "type"),
    ] {
        let (status, body) = page(&router, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["setting"], setting, "{query}: {body}");
    }
    let (status, body) = page(&router, "name=nobody").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["records"], serde_json::json!([]), "{body}");
}

/// The schema names both parameters, optional, `type` under its own name.
#[test]
fn the_schema_names_the_two_parameters() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/zones/{id}/records"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    for name in ["name", "type"] {
        let parameter = parameters
            .iter()
            .find(|parameter| parameter["name"] == name)
            .unwrap_or_else(|| panic!("no parameter {name}"));
        assert_eq!(parameter["in"], "query", "{name}");
        assert_ne!(parameter["required"], true, "{name}");
    }
}
