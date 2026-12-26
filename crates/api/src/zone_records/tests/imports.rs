//! Tests of the route that merges a zone file, `POST /api/zones/{id}/records/import`:
//! on the router of the handler alone for its answers, and through the guard of the real router
//! for its callers and its bound.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::{bare, changes, json, records};
use crate::zones::tests::{call, four_zones_state};

/// A POST of the zone file `text` to `zone` under `key`, with the query `query`, on the socket
/// with the test token, and `headers` more.
fn merge_as(
    zone: &str,
    key: &str,
    (query, text): (&str, &[u8]),
    (door, token): (crate::Door, bool),
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/records/import{query}"))
        .header("content-type", "text/plain")
        .header("idempotency-key", key);
    if token {
        request = request.header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(text.to_vec())).unwrap();
    request.extensions_mut().insert(door);
    request
}

/// [`merge_as`] of `text` into static-zone with no query, on the socket with the test token.
fn merge(key: &str, text: &str) -> Request<Body> {
    merge_as(
        "static-zone",
        key,
        ("", text.as_bytes()),
        (crate::Door::Socket, true),
        &[],
    )
}

/// The counts of a body of a merge.
fn counts(value: &serde_json::Value) -> [u64; 4] {
    ["added", "removed", "in_effect", "skipped"].map(|name| value[name].as_u64().unwrap())
}

/// A merge lands with `RecordsImported` and the version of the records after it as its `ETag`,
/// which the read of the records then gives, and the record is served. A repeat of the key gets
/// the same status, `ETag` and octets, with no second command. The same file with `replace`
/// takes the record of the set that the file does not hold, and the same again is unchanged.
/// Break: the route answering the body of a change of lines.
#[tokio::test]
async fn a_merge_lands_and_a_repeat_gets_the_same_octets() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let text = "$TTL 300\nnew IN A 192.0.2.50\nns IN A 192.0.2.1\n";
    let (status, tag, body) = call(&router, merge("k1", text)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let landed = json(&body);
    assert_eq!(landed["result"], "applied");
    assert_eq!(counts(&landed), [1, 0, 1, 0]);
    let tag = tag.expect("an ETag");
    assert_eq!(tag, format!("\"{}\"", landed["version"].as_str().unwrap()));
    // The members in their fixed order, as the row keeps the octets.
    let at: Vec<usize> = [
        "command",
        "result",
        "version",
        "serial",
        "added",
        "removed",
        "in_effect",
        "skipped",
    ]
    .iter()
    .map(|name| body.find(&format!("\"{name}\":")).unwrap())
    .collect();
    assert!(at.is_sorted(), "{body}");
    assert_eq!(landed.as_object().unwrap().len(), 8, "{body}");
    let (_, read, page) = call(&router, records("static-zone")).await;
    assert_eq!(read, Some(tag.clone()));
    assert!(
        page.contains("new.static.test. 300 IN A 192.0.2.50"),
        "{page}"
    );
    let (status, again, repeat) = call(&router, merge("k1", text)).await;
    assert_eq!((status, again, repeat), (StatusCode::OK, Some(tag), body));
    assert_eq!(changes(&manager).len(), 1, "one command");

    let replaced = merge_as(
        "static-zone",
        "k2",
        ("?replace=true", b"$TTL 300\nwww IN A 192.0.2.7\n"),
        (crate::Door::Socket, true),
        &[],
    );
    let (status, _, body) = call(&router, replaced).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(counts(&json(&body)), [1, 1, 0, 0]);
    let (status, _, body) = call(&router, merge("k3", text)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["result"], "unchanged");
}

/// Each refusal of the file alone is its rule with `list` `file`, the `line` of the file and the
/// `excerpt` of that line without its line end, and no `index`. It keeps nothing, so the same key
/// with another file then lands. Break: the line of the edit given in place of the line of the
/// file, or the refusal stored under the key.
#[tokio::test]
async fn a_refusal_of_the_file_names_its_line_and_keeps_nothing() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let many: String = std::iter::once(String::from("$TTL 300\n"))
        .chain((0..10_001).map(|at| format!("h{at} IN A 192.0.2.9\n")))
        .collect();
    /// The file, the status, the rule, the line and the excerpt.
    type Case<'a> = (&'a str, u16, &'a str, Option<u64>, Option<&'a str>);
    let cases: [Case<'_>; 6] = [
        (
            "$TTL 300\n$INCLUDE other.zone\n",
            422,
            "invalid-import",
            Some(2),
            Some("$INCLUDE other.zone"),
        ),
        (
            "ok 300 IN A 192.0.2.1\r\nbad 300 IN A nowhere\r\n",
            422,
            "invalid-import",
            Some(2),
            Some("bad 300 IN A nowhere"),
        ),
        (
            "x 300 IN ANAME lb.example.net.\n",
            422,
            "aname",
            Some(1),
            Some("x 300 IN ANAME lb.example.net."),
        ),
        (
            "a 300 IN A 192.0.2.1\na 300 IN A 192.0.2.1\n",
            422,
            "named-twice",
            Some(2),
            Some("a 300 IN A 192.0.2.1"),
        ),
        ("$TTL 300\n; nothing\n", 422, "invalid-import", None, None),
        (
            &many,
            413,
            "too-many-records",
            Some(10_002),
            Some("h10000 IN A 192.0.2.9"),
        ),
    ];
    for (text, status, rule, line, excerpt) in cases {
        let (got, tag, body) = call(&router, merge("k1", text)).await;
        assert_eq!((got.as_u16(), tag), (status, None), "{body}");
        let value = json(&body);
        assert_eq!(value["rule"], rule, "{body}");
        assert_eq!(value["type"], format!("/problems/{rule}"), "{body}");
        assert!(value.get("index").is_none(), "{body}");
        match line {
            Some(line) => {
                assert_eq!(value["list"], "file", "{body}");
                assert_eq!(value["line"], line, "{body}");
                assert_eq!(value["excerpt"].as_str(), excerpt, "{body}");
            }
            None => assert!(
                value.get("list").is_none() && value.get("line").is_none(),
                "{body}"
            ),
        }
    }
    assert!(changes(&manager).is_empty(), "nothing kept");
    let (status, _, body) = call(&router, merge("k1", "z 300 IN A 192.0.2.60\n")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A refusal of the zone is kept under the key with the line of the file and its excerpt, and a
/// repeat of the key gets the same octets: a record whose lifetime is not that of its set, at a
/// line of a file of CRLF line ends, and a line whose character of two octets sits across octet
/// 200, cut before it. Break: the excerpt cut inside the character, or a repeat that parses again.
#[tokio::test]
async fn a_refusal_of_the_zone_is_kept_with_its_line_of_the_file() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    // A comment of the file is part of its line, so the excerpt quotes it as the file has it.
    let long = format!("ns 600 IN A 192.0.2.8 ; {}é", "a".repeat(175));
    assert_eq!(long.find('é'), Some(199));
    let cases = [
        (
            "k1",
            String::from("$TTL 300\r\n; a comment\r\n\r\nns 600 IN A 192.0.2.7\r\n"),
            4,
            String::from("ns 600 IN A 192.0.2.7"),
        ),
        ("k2", format!("{long}\n"), 1, long[..199].to_owned()),
    ];
    for (key, text, line, excerpt) in cases {
        let (status, _, body) = call(&router, merge(key, &text)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let value = json(&body);
        assert_eq!(value["rule"], "lifetime-differs", "{body}");
        assert_eq!(
            (&value["list"], &value["line"]),
            (&serde_json::json!("file"), &serde_json::json!(line))
        );
        assert_eq!(value["excerpt"], excerpt.as_str(), "{body}");
        assert!(value["command"].is_string(), "kept under the key: {body}");
        let (again, _, repeat) = call(&router, merge(key, &text)).await;
        assert_eq!((again, repeat), (status, body));
    }
    assert_eq!(changes(&manager).len(), 2);
}

/// A body that is not UTF-8 is `400` `unreadable-body`, and a `replace` that is not `true` or
/// `false`, or a query this route does not take, is `400` `bad-request`. Each keeps nothing.
#[tokio::test]
async fn a_body_or_a_query_that_does_not_read_is_400() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let cases: [(&str, &[u8], &str); 4] = [
        ("", b"www IN A 192.0.2.1 \xff\n", "unreadable-body"),
        ("?replace=maybe", b"www 300 IN A 192.0.2.1\n", "bad-request"),
        ("?replace=1", b"www 300 IN A 192.0.2.1\n", "bad-request"),
        ("?merge=true", b"www 300 IN A 192.0.2.1\n", "bad-request"),
    ];
    for (query, text, token) in cases {
        let request = merge_as(
            "static-zone",
            "k1",
            (query, text),
            (crate::Door::Socket, true),
            &[],
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(
            json(&body)["type"],
            format!("/problems/{token}"),
            "{query}: {body}"
        );
    }
    assert!(changes(&manager).is_empty());
}

/// A key that a change of lines used is `key-reused` for a merge, and the other way. Break: one
/// fingerprint for both routes.
#[tokio::test]
async fn a_key_is_reused_across_the_two_routes() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let (status, _, _) = call(&router, super::post("static-zone", "k1", super::ADD)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = call(
        &router,
        merge("k1", "new.static.test. 300 IN A 192.0.2.50\n"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(json(&body)["type"], "/problems/key-reused");
    let (status, _, _) = call(&router, merge("k2", "m 300 IN A 192.0.2.61\n")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = call(&router, super::post("static-zone", "k2", super::ADD)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(json(&body)["type"], "/problems/key-reused");
}

/// Through the guard: a viewer is `403` on each door, no credential `401` (so is another uid on the
/// socket, which the accept gives no word of the kernel), the server's own uid on the socket
/// lands, and a session cookie is `403` without its forgery
/// token and lands with it, on each door. A body past 1 MiB is `413` before the handler, declared
/// or streamed with no length. Break: the guard row of the route
/// without the kernel's word, or with the bound of a small body.
#[tokio::test]
async fn the_guard_holds_the_callers_and_the_bound() {
    let (_dir, viewer, viewer_manager) = four_zones_state(Role::Viewer);
    for door in [crate::Door::Socket, crate::Door::Api] {
        let router = crate::testing::router(viewer.clone(), door);
        let request = |token| {
            merge_as(
                "static-zone",
                "k1",
                ("", b"w 300 IN A 192.0.2.1\n"),
                (door, token),
                &[],
            )
        };
        let (status, _, body) = call(&router, request(false)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?}: {body}");
        let (status, _, body) = call(&router, request(true)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{door:?}: {body}");
    }
    assert!(changes(&viewer_manager).is_empty());

    let (_dir, operator, manager) = four_zones_state(Role::Operator);
    let socket = crate::testing::router(operator.clone(), crate::Door::Socket);
    let mut word = merge_as(
        "static-zone",
        "k2",
        ("", b"w 300 IN A 192.0.2.52\n"),
        (crate::Door::Socket, false),
        &[],
    );
    word.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&socket, word).await;
    assert_eq!(status, StatusCode::OK, "the kernel's word: {body}");
    // Another uid on the socket gets no word of the kernel: the accept of the socket gives it
    // none (`trusted` in lib.rs), so its request is one with no credential, the `401` above.
    // A session cookie needs its forgery token, on each door.
    let cookie = super::guarded::session(&operator);
    for (door, key) in [(crate::Door::Socket, "k6"), (crate::Door::Api, "k7")] {
        let router = crate::testing::router(operator.clone(), door);
        let text = format!("{key} 300 IN A 192.0.2.56\n");
        let forged = merge_as(
            "static-zone",
            key,
            ("", text.as_bytes()),
            (door, false),
            &[("cookie", cookie.as_str())],
        );
        let (status, _, body) = call(&router, forged).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{door:?} without the token: {body}"
        );
        let whole = merge_as(
            "static-zone",
            key,
            ("", text.as_bytes()),
            (door, false),
            &[
                ("cookie", cookie.as_str()),
                ("x-csrf-token", "the-forgery-token"),
            ],
        );
        let (status, _, body) = call(&router, whole).await;
        assert_eq!(status, StatusCode::OK, "{door:?} with the token: {body}");
    }

    let big = format!("w 300 IN TXT \"{}\"\n", "a".repeat(1024 * 1024));
    let mut streamed = merge("k3", &big);
    streamed.headers_mut().remove("content-length");
    let (status, _, body) = call(&socket, streamed).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    let mut declared = merge("k4", "w 300 IN A 192.0.2.1\n");
    declared.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        axum::http::HeaderValue::from(1024 * 1024 + 1),
    );
    let (status, _, _) = call(&socket, declared).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(changes(&manager).len(), 3);
}

/// The document of the API names the route, its role, its query and its answers: `RecordsImported`
/// for the `200`, the problems of the record route for the rest, and the reference page holds it.
#[tokio::test]
async fn the_document_names_the_route() {
    use utoipa::OpenApi as _;

    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let route = &document["paths"]["/api/zones/{id}/records/import"]["post"];
    assert_eq!(
        route["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/RecordsImported"
    );
    assert_eq!(
        route["responses"]["422"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/RecordRefusal"
    );
    let names: Vec<&str> = route["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|parameter| parameter["name"].as_str())
        .collect();
    assert!(names.contains(&"replace"), "{names:?}");
    assert!(
        route["description"]
            .as_str()
            .unwrap()
            .contains("Role: `operator` or `admin`")
    );
    assert!(crate::reference::page().contains("/api/zones/{id}/records/import"));
}

/// A settled merge answers an exact retry with its stored octets, also where its text no longer
/// reads against the apex of the zone now, and also where no lookup runs before the parse because
/// every place among the lookups is taken: the row of the key answers before a refusal of the file.
/// With a place free, the lookup answers before any parse. The text holds `www2` and
/// `www2.child.static.test.`, two records under `static.test`, and one record named twice under
/// `child.static.test`. Breaks: the row not asked before a refusal of the file; the lookup moved
/// after the parse.
#[tokio::test]
async fn a_settled_merge_answers_its_retry_whatever_the_apex_now() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let text = "$TTL 300\nwww2 IN A 192.0.2.60\nwww2.child.static.test. IN A 192.0.2.60\n";
    let (status, tag, first) = call(&router, merge("k1", text)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "tester".into(),
    };
    manager
        .zones()
        .checkpoint(
            &zone::ZoneId::new("static-zone").unwrap(),
            (
                origin,
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(290),
        )
        .unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("move-apex").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/static-zone/zone.toml"),
                    content: String::from("name = \"child.static.test\"\nkind = \"primary\"\n"),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let (status, _, body) = call(&router, merge("k2", text)).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the text no longer reads: {body}"
    );
    assert_eq!(json(&body)["rule"], "named-twice", "{body}");

    super::super::LOOKUPS_FULL.with(|full| full.set(true));
    super::super::import::PARSES.with(|parses| parses.set(0));
    let retry = call(&router, merge("k1", text)).await;
    super::super::LOOKUPS_FULL.with(|full| full.set(false));
    assert_eq!(retry, (StatusCode::OK, tag.clone(), first.clone()));
    assert_eq!(super::super::import::PARSES.with(std::cell::Cell::get), 1);

    super::super::import::PARSES.with(|parses| parses.set(0));
    let retry = call(&router, merge("k1", text)).await;
    assert_eq!(retry, (StatusCode::OK, tag, first));
    assert_eq!(
        super::super::import::PARSES.with(std::cell::Cell::get),
        0,
        "the lookup answers before any parse"
    );
}

/// A refusal of the zone at a note, at a record of three lines and at a line past 65,535 is kept
/// with the line of the file and its excerpt, and a repeat of the key gets the same octets: an
/// expiry time in a zone without `record_expiry` (`expiry-off`, the line of its record), a record
/// whose excerpt is the first of its lines, and a line that no `u16` holds. A replace item of a
/// merge comes from a record of the file, whose add ranks before it, so no refusal of the zone
/// names a replace item first.
#[tokio::test]
async fn a_refusal_at_a_note_and_at_far_lines_is_kept_in_exact_bytes() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let far = format!("{}ns 600 IN A 192.0.2.7\n", "\n".repeat(65_536));
    let cases = [
        (
            "k1",
            String::from("w 300 IN A 192.0.2.1 ;expires=2099-01-01T00:00:00Z\n"),
            "expiry-off",
            1,
            "w 300 IN A 192.0.2.1 ;expires=2099-01-01T00:00:00Z",
        ),
        (
            "k2",
            String::from("ns 600 IN A (\n  192.0.2.7\n  )\n"),
            "lifetime-differs",
            1,
            "ns 600 IN A (",
        ),
        (
            "k3",
            far,
            "lifetime-differs",
            65_537,
            "ns 600 IN A 192.0.2.7",
        ),
    ];
    for (key, text, rule, line, excerpt) in cases {
        let (status, _, body) = call(&router, merge(key, &text)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {body}");
        let value = json(&body);
        assert_eq!(value["rule"], rule, "{key}: {body}");
        assert_eq!(
            (&value["list"], &value["line"], &value["excerpt"]),
            (
                &serde_json::json!("file"),
                &serde_json::json!(line),
                &serde_json::json!(excerpt)
            ),
            "{key}: {body}"
        );
        let again = call(&router, merge(key, &text)).await;
        assert_eq!((again.0, again.2), (status, body), "{key}");
    }
}
