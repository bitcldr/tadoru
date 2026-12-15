//! The `409 zone-kind` of the local root: each route that reads, writes, freezes, thaws or
//! checkpoints the records of a zone answers it, as the local root holds no zone of the set, and
//! never the `404` of no zone.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tadoru_core::Role;

use crate::zone_local_root::tests::harness::{RECURSE, ROOT_META, rooted};
use crate::zones::tests::call;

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

/// Each route of the records answers `409 zone-kind` for the local root, with the setting `kind`,
/// or the rule `kind` on the two routes that answer a problem of records, and the words by
/// literal. The control: the primary `plain-test` does not meet that refusal. Breaks: the
/// local root out of `zone_kind::words_of`, and the old order of `refused_by_view`, which looks
/// for the zone first.
#[tokio::test]
async fn each_route_of_the_records_of_the_local_root_is_409_zone_kind() {
    let routes: [(&str, &str, &str, &str); 8] = [
        ("GET", "records", "", ""),
        ("GET", "export", "", ""),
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
    let rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    rooted.load(2_026_121_501);
    let router = rooted.router();
    // The owner of a record under each zone, and the origin of a file of it.
    for (zone, apex, origin) in [
        ("root", "com", "."),
        ("plain-test", "plain.test", "plain.test."),
    ] {
        for (method, route, content_type, body) in routes {
            let body = match route {
                "import" => format!(
                    "$ORIGIN {origin}\n$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n\
                     @ IN NS ns\nns IN A 192.0.2.1\n"
                ),
                _ => body.replace('@', apex),
            };
            let key = format!("{zone}-{}", route.replace('/', "-"));
            let mut headers = vec![("idempotency-key", key.as_str())];
            if !content_type.is_empty() {
                headers.push(("content-type", content_type));
            }
            let path = format!("/api/zones/{zone}/{route}");
            let (status, _, text) = call(&router, ask(method, &path, &headers, &body)).await;
            let answer: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
            let refused = answer["type"] == "/problems/zone-kind";
            if zone == "plain-test" {
                assert!(!refused, "{route}: {answer}");
                continue;
            }
            assert_eq!(status, StatusCode::CONFLICT, "{method} {route}: {answer}");
            assert!(refused, "{route}: {answer}");
            assert_eq!(answer["title"], super::TITLE, "{route}");
            assert_eq!(
                answer["detail"],
                super::local_root_words(&zone::ZoneId::new("root").unwrap()),
                "{route}"
            );
            let field = match route {
                "records" if method == "POST" => "rule",
                "records/import" => "rule",
                _ => "setting",
            };
            assert_eq!(answer[field], "kind", "{method} {route}: {answer}");
        }
    }
}

/// A viewer reads the local root, and its records and its export are `409 zone-kind`, never a page
/// of the records of the copy. Break: the local root arm of `at_head` taken out.
#[tokio::test]
async fn a_viewer_reads_no_record_of_the_local_root() {
    let rooted = rooted(Role::Viewer, ROOT_META, RECURSE);
    rooted.load(2_026_121_501);
    let read = rooted.one().await;
    assert_eq!(read["kind"], "local_root", "{read}");
    for route in ["records", "export"] {
        let (status, answer) = rooted
            .send("GET", &format!("/api/zones/root/{route}"), None)
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
    }
}
