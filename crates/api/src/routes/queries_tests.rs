#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::routes::tests::{
    LOG_OUTER, call, get, patch, place_log, served, settled, signed, wait_for_rows,
    with_unplaced_log,
};

/// The query log answers a range, filters by client, and pages. Every role
/// reads it, which is what `viewer` is for.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_query_log_answers_a_range() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/queries")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    // Newest first, which is the order somebody reading a log wants.
    assert_eq!(rows[0]["at"], 2000);
    assert_eq!(rows[0]["name"], "two.example.");
    assert_eq!(rows[0]["source"], "forwarded");
    assert_eq!(rows[0]["kind"], "query");
    assert_eq!(answered["dropped_in_range"], 0);

    // The blocking columns of the blocked row, which the older of the two is. The origin
    // is the word the column holds rather than the number the enum is, and a row nothing
    // blocked leaves it out rather than carrying a word.
    assert_eq!(rows[1]["source"], "blocked");
    assert_eq!(rows[1]["block_origin"], "group");
    assert_eq!(rows[1]["block_group"], "kids");
    // The group of the client is on every row, the unblocked one too.
    assert_eq!(rows[0]["client_group"], "kids", "{body}");
    assert_eq!(rows[1]["client_group"], "kids", "{body}");
    assert!(rows[0]["block_origin"].is_null(), "{body}");

    // The two columns of a cloaked block. `chain` answers as a list of names rather than the
    // JSON text the column holds, so a caller reads it without a second parse. Found by
    // review, which had this route answering a column nothing asserted.
    assert_eq!(rows[1]["block_name"], "tracker.adtech.test.", "{body}");
    assert_eq!(
        rows[1]["chain"],
        serde_json::json!(["one.example.", "tracker.adtech.test."]),
        "{body}"
    );
    assert!(rows[0]["chain"].is_null(), "{body}");

    // The codes answer as a list of numbers, and a row with none as an empty list. An absent
    // field is a row nobody recorded codes for, which is a different thing.
    assert_eq!(
        rows[1]["extended_errors"],
        serde_json::json!([15]),
        "{body}"
    );
    assert_eq!(rows[0]["extended_errors"], serde_json::json!([]), "{body}");

    // The path answers as an object rather than the JSON text that the column holds, and a
    // step of the forwarding mode has no zone. The blocked row holds a text that does not
    // read, and answers no path rather than an error.
    assert_eq!(
        rows[0]["path"],
        serde_json::json!({
            "steps": [
                {"server": "192.0.2.53:53", "protocol": "udp", "name": "two.example.",
                 "qtype": 1, "answer": "timeout", "queries": 1, "elapsed_us": 2000000,
                 "for": "answer"},
                {"server": "192.0.2.54:853", "protocol": "tls", "zone": "example.",
                 "name": "two.example.", "qtype": 1, "answer": "answer", "queries": 2,
                 "elapsed_us": 9000, "for": "chain"}
            ],
            "left_out": 1
        }),
        "{body}"
    );
    assert!(rows[1].get("path").is_none(), "{body}");

    // The transport as its word and the AA bit, and neither on a row of an older build.
    assert_eq!(rows[0]["transport"], "https", "{body}");
    assert_eq!(rows[0]["authoritative"], false, "{body}");
    assert!(rows[1].get("transport").is_none(), "{body}");
    assert!(rows[1].get("authoritative").is_none(), "{body}");

    // A range that holds one of them.
    let (_, body) = call(&router, get("/api/queries?from=1500&to=2500")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");

    // A client that asked nothing.
    let (_, body) = call(&router, get("/api/queries?client=198.51.100.9")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(answered["rows"].as_array().unwrap().is_empty(), "{body}");

    // And a limit.
    let (_, body) = call(&router, get("/api/queries?limit=1")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");
}

/// A range that holds nothing, and a client that is not an address, are
/// refused rather than answered with an empty list.
#[tokio::test]
async fn a_range_that_cannot_be_read_is_refused() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/queries?from=2000&to=1000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = call(&router, get("/api/queries?client=not-an-address")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// The answer of one read of the query log, as JSON.
async fn page_of(router: &Router, path: &str) -> serde_json::Value {
    let (status, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

/// The names of the rows of one answer, in its order.
fn names_of(page: &serde_json::Value) -> Vec<String> {
    page["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| row["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Each parameter of the cursor, on the two rows of the test server, at 1000 and 2000, whose ids
/// the log gives. Break: a route that drops the ceiling of `before`, or reads `limit` past the
/// reader's bound, fails here.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_query_log_answers_each_cursor_parameter() {
    let (_dir, router, _) = served();

    let first = page_of(&router, "/api/queries?limit=1").await;
    let two = first["rows"][0]["id"].as_i64().expect("an id");
    assert_eq!(names_of(&first), ["two.example."], "{first}");
    assert_eq!(first["before"], format!("v1.2000.{two}.{two}"), "{first}");
    assert_eq!(first["after"], format!("v1.{two}"), "{first}");
    assert_eq!(first["caught_up"], true, "{first}");
    assert_eq!(first["limit"], 1, "{first}");
    assert_eq!(first["unreadable"], 0, "{first}");

    // The next older page is the last, so it has no `before`.
    let older = page_of(
        &router,
        &format!("/api/queries?limit=1&before=v1.2000.{two}.{two}"),
    )
    .await;
    assert_eq!(names_of(&older), ["one.example."], "{older}");
    let one = older["rows"][0]["id"].as_i64().expect("an id");
    assert!(one < two, "{older}");
    assert!(older.get("before").is_none(), "{older}");
    // A full last page leaves `before` out too: the reader takes one row past `limit`.
    let whole = page_of(&router, "/api/queries?limit=2").await;
    assert_eq!(names_of(&whole), ["two.example.", "one.example."]);
    assert!(whole.get("before").is_none(), "{whole}");

    // Nothing is newer than the first read, and from before the first row both rows are.
    let newer = page_of(&router, &format!("/api/queries?after=v1.{two}")).await;
    assert!(names_of(&newer).is_empty(), "{newer}");
    assert!(newer.get("before").is_none(), "{newer}");
    assert_eq!(newer["after"], format!("v1.{two}"));
    assert_eq!(newer["caught_up"], true);
    let all = page_of(
        &router,
        &format!("/api/queries?after=v1.{}&limit=1", one - 1),
    )
    .await;
    assert_eq!(names_of(&all), ["one.example."], "{all}");
    assert_eq!(all["after"], format!("v1.{one}"));
    assert_eq!(all["caught_up"], false);

    // A cursor past every id that this log gave or holds in reserve is from another log, so the
    // read starts again.
    let past = (1_i64 << 53) - 1;
    let other = page_of(
        &router,
        &format!("/api/queries?before=v1.9000.{past}.{past}"),
    )
    .await;
    assert_eq!(names_of(&other), ["two.example.", "one.example."]);
    let other = page_of(&router, &format!("/api/queries?after=v1.{past}")).await;
    // The rows of a newer read are newest first by `at` too.
    assert_eq!(names_of(&other), ["two.example.", "one.example."]);

    // `limit` reads as 1 to 1000, as the reader reads it, and the answer says which.
    for (asked, used) in [("", 1000), ("&limit=0", 1), ("&limit=5000", 1000)] {
        let page = page_of(&router, &format!("/api/queries?from=0{asked}")).await;
        assert_eq!(page["limit"], used, "{asked}: {page}");
    }
}

/// Both cursors in one request, and a cursor that is not one, are 400s that say which.
#[tokio::test]
async fn a_cursor_that_cannot_be_read_is_refused() {
    let (_dir, router, _) = served();
    for (path, kind, says) in [
        (
            "/api/queries?before=v1.2000.2.2&after=v1.2",
            "/problems/bad-request",
            "before or after, not both",
        ),
        (
            "/api/queries?before=v1.2",
            "/problems/bad-cursor",
            "before: ",
        ),
        (
            "/api/queries?before=2000",
            "/problems/bad-cursor",
            "before: ",
        ),
        (
            "/api/queries?after=v1.2000.2.2",
            "/problems/bad-cursor",
            "after: ",
        ),
        ("/api/queries?after=v1.x", "/problems/bad-cursor", "after: "),
        ("/api/queries?after=", "/problems/bad-cursor", "after: "),
    ] {
        let (status, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], kind, "{path}: {body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap_or_default()
                .contains(says),
            "{path}: {body}"
        );
    }
}

/// A walk to older rows and a poll of newer ones, through the route, while the writer adds
/// rows: each row comes once, and a late row with an old `at` comes from the poll. Break: a
/// `before` whose ceiling reads larger than it was starts the walk again.
#[tokio::test]
async fn a_walk_older_and_a_poll_newer_give_each_row_once() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a query log");
    let record = |at: i64, name: &str| {
        log.record_stamped(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    for (at, name) in [
        (3000, "c.example."),
        (1500, "b.example."),
        (2500, "d.example."),
    ] {
        record(at, name);
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 5).await;

    let mut seen = Vec::new();
    let first = page_of(&router, "/api/queries?limit=2").await;
    seen.extend(names_of(&first));
    let after = first["after"].as_str().expect("after").to_string();

    // Written after the first read: one older than every row, one newer.
    record(500, "late.example.");
    record(4000, "new.example.");
    wait_for_rows(&router, 7).await;

    // A bound on the pages, so a walk that never ends fails rather than hangs.
    // A `before` read answers the `after` of the first page of its walk, though rows came
    // since, and says that more wait past it. The poll keeps its own `after`.
    let second = page_of(
        &router,
        &format!(
            "/api/queries?limit=2&before={}",
            first["before"].as_str().expect("before")
        ),
    )
    .await;
    assert_eq!(second["after"], first["after"], "{second}");
    assert_eq!(second["caught_up"], false, "{second}");

    let mut before = first["before"].as_str().map(String::from);
    let mut pages = 0;
    while let Some(cursor) = before {
        pages += 1;
        assert!(pages <= 10, "the walk does not end: {seen:?}");
        let page = page_of(&router, &format!("/api/queries?limit=2&before={cursor}")).await;
        seen.extend(names_of(&page));
        before = page["before"].as_str().map(String::from);
    }
    assert_eq!(
        seen,
        [
            "c.example.",
            "d.example.",
            "two.example.",
            "b.example.",
            "one.example."
        ]
    );

    let mut after = after;
    let mut polled = Vec::new();
    for _ in 0..10 {
        let page = page_of(&router, &format!("/api/queries?limit=1&after={after}")).await;
        polled.extend(names_of(&page));
        after = page["after"].as_str().expect("after").to_string();
        if page["caught_up"] == true {
            break;
        }
    }
    assert_eq!(polled, ["late.example.", "new.example."]);
    drop(writer);
}

/// The sort through the route: a walk of `before` cursors slowest first gives each row once
/// in that order, ties newest first, and fastest first the other way round. The same `after`
/// gives the same rows under two orders, each in its own. A cursor of another order is
/// refused. Break: a route that reads `filtered` and drops the order, or a `before` that loses
/// its words.
#[tokio::test]
async fn the_sort_walks_each_row_once_in_its_order() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
    let log = state.query_log.clone().expect("a query log");
    let record = |at: i64, elapsed_us: u64, name: &str| {
        log.record_stamped(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            elapsed: std::time::Duration::from_micros(elapsed_us),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    // The two rows of the test server took 0 µs, at 1000 and 2000.
    for (at, elapsed_us, name) in [(3000, 50, "c."), (1500, 900, "b."), (2500, 50, "d.")] {
        record(at, elapsed_us, name);
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 5).await;

    let walk = |order: &'static str| {
        let router = router.clone();
        async move {
            let base = format!("/api/queries?limit=2&sort=duration&order={order}");
            let mut page = page_of(&router, &base).await;
            assert_eq!(page["sort"], "duration", "{page}");
            assert_eq!(page["order"], order, "{page}");
            let mut seen = names_of(&page);
            for _ in 0..10 {
                let Some(before) = page["before"].as_str().map(String::from) else {
                    return (seen, page["after"].as_str().expect("after").to_string());
                };
                assert!(
                    before.starts_with(&format!("v2.duration.{order}.")),
                    "{before}"
                );
                page = page_of(&router, &format!("{base}&before={before}")).await;
                seen.extend(names_of(&page));
            }
            panic!("the walk does not end: {seen:?}");
        }
    };
    let (slowest, after) = walk("desc").await;
    assert_eq!(slowest, ["b.", "c.", "d.", "two.example.", "one.example."]);
    let (fastest, _) = walk("asc").await;
    assert_eq!(fastest, ["one.example.", "two.example.", "d.", "c.", "b."]);

    // Rows written since come with `after` under any order, each in its own.
    record(500, 10, "late.");
    record(4000, 70, "new.");
    wait_for_rows(&router, 7).await;
    let newer = page_of(
        &router,
        &format!("/api/queries?sort=duration&after={after}"),
    )
    .await;
    assert_eq!(names_of(&newer), ["new.", "late."], "{newer}");
    let newer = page_of(&router, &format!("/api/queries?order=asc&after={after}")).await;
    assert_eq!(names_of(&newer), ["late.", "new."], "{newer}");
    assert_eq!(newer["sort"], "time", "{newer}");
    assert_eq!(newer["order"], "asc", "{newer}");

    // Newest first, the answer names the order of before the sort, and its cursor is `v1`.
    let first = page_of(&router, "/api/queries?limit=1").await;
    assert_eq!(
        (&first["sort"], &first["order"]),
        (&"time".into(), &"desc".into())
    );
    let v1 = first["before"].as_str().expect("before").to_string();
    assert!(v1.starts_with("v1."), "{v1}");
    let sorted = page_of(&router, "/api/queries?limit=1&sort=duration").await;
    let v2 = sorted["before"].as_str().expect("before").to_string();
    for (path, says) in [
        (
            format!("/api/queries?sort=duration&before={v1}"),
            "of another sort",
        ),
        (format!("/api/queries?before={v2}"), "of another sort"),
        (
            format!("/api/queries?sort=duration&order=asc&before={v2}"),
            "of another sort",
        ),
        (String::from("/api/queries?sort=took"), "sort: \"took\""),
        (String::from("/api/queries?order=up"), "order: \"up\""),
    ] {
        let (status, body) = call(&router, get(&path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(says), "{path}: {body}");
    }
    // The same `v2` reads with its own words: after `b.`, the slowest, comes `new.`.
    let next = page_of(
        &router,
        &format!("/api/queries?limit=1&sort=duration&before={v2}"),
    )
    .await;
    assert_eq!(names_of(&next), ["new."], "{next}");

    // No credential reads no order.
    let bare = Request::builder()
        .uri("/api/queries?sort=duration")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
    drop(writer);
}

/// With `to` left out, a row of the current second comes in the first read and a later one in
/// the poll. A default `to` of the start of this second, or of now, left both out, and the
/// poll moved past them for good. Break: `to` of `now_seconds() * 1000` again.
#[tokio::test]
async fn rows_of_the_current_second_come_with_no_to() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a query log");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let record = |at: i64, name: &str| {
        log.record_stamped(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    // Now, and two seconds on: a clock of the read that is a second behind still misses one.
    record(now, "now.example.");
    record(now + 2_000, "soon.example.");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 4).await;

    let first = page_of(&router, "/api/queries").await;
    assert_eq!(
        names_of(&first),
        [
            "soon.example.",
            "now.example.",
            "two.example.",
            "one.example."
        ],
        "{first}"
    );
    record(now + 2_001, "later.example.");
    wait_for_rows(&router, 5).await;
    let after = first["after"].as_str().expect("after");
    let poll = page_of(&router, &format!("/api/queries?after={after}")).await;
    assert_eq!(names_of(&poll), ["later.example."], "{poll}");
    assert_eq!(poll["caught_up"], true, "{poll}");
    drop(writer);
}

/// `transport` of a row is one of the words of `QueryTransport`, and the word of each transport
/// is the label that the rows hold. `From` has no catch-all, so every transport has a word.
/// Break: rename a word of the schema, and it differs from the label.
#[test]
fn the_words_of_a_transport_are_the_labels_the_rows_hold() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let field = &document["components"]["schemas"]["Query"]["properties"]["transport"];
    assert!(
        field
            .to_string()
            .contains("#/components/schemas/QueryTransport"),
        "{field}"
    );
    let transports = [
        tadoru_core::Transport::Udp,
        tadoru_core::Transport::Tcp,
        tadoru_core::Transport::Tls,
        tadoru_core::Transport::Https,
        tadoru_core::Transport::Quic,
        tadoru_core::Transport::Http3,
    ];
    let labels: Vec<&str> = transports.map(tadoru_core::Transport::label).to_vec();
    // The three enums of a transport of the answers: of a row of the query log, of an attempt
    // of the DNS client, and of an entry of the catalog of forwarders. Each writes `h3` for
    // HTTP/3, the word of the rows and the metrics, and not `http3`, which
    // `rename_all` makes of the variant. Break: leave out the `rename` of one.
    for schema in ["QueryTransport", "DnsClientTransport", "ForwarderTransport"] {
        let words = &document["components"]["schemas"][schema]["enum"];
        assert_eq!(*words, serde_json::json!(labels), "{schema}");
    }
    for transport in transports {
        let label = transport.label();
        assert_eq!(
            serde_json::to_value(QueryTransport::from(transport)).unwrap(),
            label
        );
        assert_eq!(
            serde_json::to_value(crate::dns_client::DnsClientTransport::from(transport)).unwrap(),
            label
        );
        assert_eq!(
            serde_json::to_value(crate::forwarder_catalog::ForwarderTransport::from(
                transport
            ))
            .unwrap(),
            label
        );
    }
}

/// The parameters of the query log are optional query parameters in the OpenAPI
/// document. A handler that takes a `Result` of its query lost the `in` of them once, and the
/// document then listed them as required path parameters. Found by review.
#[test]
fn the_parameters_of_the_query_log_are_optional_query_parameters() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = parameters
        .iter()
        .filter_map(|parameter| parameter["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "from",
            "to",
            "client",
            "name",
            "subtree",
            "name_contains",
            "qtype",
            "rcode",
            "failure",
            "source",
            "policy",
            "group",
            "client_name",
            "limit",
            "sort",
            "order",
            "before",
            "after"
        ]
    );
    // `sort` and `order` are closed words, in the parameters and in the answer.
    for (name, schema) in [("sort", "QuerySort"), ("order", "QueryOrder")] {
        let reference = format!("#/components/schemas/{schema}");
        let parameter = parameters
            .iter()
            .find(|parameter| parameter["name"] == name);
        assert_eq!(parameter.unwrap()["schema"]["$ref"], reference.as_str());
        let field = &document["components"]["schemas"]["Queries"]["properties"][name];
        assert_eq!(field["$ref"], reference.as_str(), "{field}");
    }
    for parameter in &parameters {
        assert_eq!(parameter["in"], "query", "{parameter}");
        assert_ne!(parameter["required"], true, "{parameter}");
    }
}

/// Each filter of the query log on the two rows of the test server: a blocked query for
/// `one.example.` at 1000 and a forwarded one for `two.example.` at 2000, both type A, NOERROR,
/// `applied`, from `kids-tablet` of the group `kids`. The matching of each column is the test
/// of `state`; this one holds the wiring.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_query_log_reads_each_filter() {
    let (_dir, router, _) = served();
    for (query, want) in [
        ("name=TWO.Example", &["two.example."][..]),
        (
            "name=example&subtree=true",
            &["two.example.", "one.example."],
        ),
        ("name=example", &[]),
        ("name_contains=EXAMPLE", &["two.example.", "one.example."]),
        ("name_contains=two", &["two.example."]),
        ("name_contains=e.ex", &["one.example."]),
        ("name_contains=ample.", &["two.example.", "one.example."]),
        ("name_contains=zzz", &[]),
        (
            "name=example&subtree=true&name_contains=on",
            &["one.example."],
        ),
        ("qtype=A,AAAA", &["two.example.", "one.example."]),
        ("qtype=28", &[]),
        ("rcode=NOERROR", &["two.example.", "one.example."]),
        ("rcode=SERVFAIL,REFUSED", &[]),
        ("failure=true", &[]),
        ("failure=false", &["two.example.", "one.example."]),
        ("source=blocked", &["one.example."]),
        ("source=cache,forwarded", &["two.example."]),
        ("policy=applied", &["two.example.", "one.example."]),
        ("policy=bypassed,group-off", &[]),
        ("group=kids", &["two.example.", "one.example."]),
        ("group=adults", &[]),
        (
            "client_name=kids-tablet&source=forwarded",
            &["two.example."],
        ),
        ("client_name=laptop", &[]),
        ("client=192.0.2.7&name=one.example.", &["one.example."]),
    ] {
        let page = page_of(&router, &format!("/api/queries?{query}")).await;
        assert_eq!(names_of(&page), want, "{query}");
    }

    // A value that does not read is a 400 that names the words of the filter.
    for (query, says) in [
        ("source=cached", "cache, stale, synthesized"),
        ("rcode=SERVFAILED", "by number, from 0 to 4095"),
        ("subtree=true", "subtree goes with name"),
        ("name=.&subtree=true", "the root with subtree=true"),
        ("failure=maybe", "true or false"),
        (
            "qtype=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
            "16 values at most",
        ),
    ] {
        let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body.contains(says), "{query}: {body}");
    }

    // The closed words are enums of the document, written with commas.
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    let source = parameters
        .iter()
        .find(|parameter| parameter["name"] == "source")
        .unwrap();
    assert_eq!(source["style"], "form", "{source}");
    assert_eq!(source["explode"], false, "{source}");
    assert_eq!(
        source["schema"]["items"]["$ref"], "#/components/schemas/QuerySource",
        "{source}"
    );
    let subtree = parameters
        .iter()
        .find(|parameter| parameter["name"] == "subtree")
        .unwrap();
    assert_eq!(subtree["schema"]["type"], "boolean", "{subtree}");
    let contains = parameters
        .iter()
        .find(|parameter| parameter["name"] == "name_contains")
        .unwrap();
    assert_eq!(contains["schema"]["type"], "string", "{contains}");
    assert_eq!(contains["schema"]["maxLength"], 255, "{contains}");
    assert_eq!(contains["schema"]["minLength"], 1, "{contains}");
    // The open lists are arrays of text, written with commas too.
    for name in ["qtype", "rcode"] {
        let list = parameters
            .iter()
            .find(|parameter| parameter["name"] == name)
            .unwrap();
        assert_eq!(list["style"], "form", "{list}");
        assert_eq!(list["explode"], false, "{list}");
        assert_eq!(list["schema"]["items"]["type"], "string", "{list}");
    }
}

/// A query that does not read, such as `before` sent twice, is a problem document.
#[tokio::test]
async fn a_query_that_does_not_read_is_a_problem() {
    let (_dir, router, _) = served();
    for path in [
        "/api/queries?before=v1.2000.2.2&before=v1.1000.1.2",
        "/api/queries?limit=many",
    ] {
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{path}");
    }
}

/// A viewer reads the log, and a stranger does not.
#[tokio::test]
async fn the_query_log_needs_credentials_and_any_role() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);

    assert_eq!(call(&router, get("/api/queries")).await.0, StatusCode::OK);

    let bare = Request::builder()
        .uri("/api/queries")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
}

/// With no query log, the endpoint says so rather than answering an empty
/// list. An empty answer and a log that is not running are different things.
#[tokio::test]
async fn no_query_log_is_not_an_empty_log() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.queries = None;
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, get("/api/queries")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

/// A redaction of the names, as the console sends it.
pub(super) fn redaction() -> Request<Body> {
    signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap()
}

/// The status and the `type` of what each route of the query log answers.
pub(super) async fn log_answers(router: &Router) -> Vec<(StatusCode, String)> {
    let mut answers = Vec::new();
    for request in [
        get("/api/queries"),
        redaction(),
        get("/api/stats/hourly"),
        get("/api/stats/top?kind=domains"),
        get("/api/stats/top-blocked"),
        get("/api/stats/latency"),
    ] {
        let (status, body) = call(router, request).await;
        let kind = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default()["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        answers.push((status, kind));
    }
    answers
}

/// While the query log has no place yet, each of its routes answers 503 `query-log-starting`
/// and does not wait for the start. Break: a route that answers the error of the store as
/// `storage`, and 500.
#[tokio::test]
async fn the_query_log_routes_answer_starting_while_the_log_opens() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let telemetry = with_unplaced_log(&mut state);
    let router = crate::testing::router(state, crate::Door::Socket);

    for (status, kind) in log_answers(&router).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "/problems/query-log-starting");
    }
    assert_eq!(telemetry.store.lifecycle(), query_log::Lifecycle::Opening);
    drop((telemetry, writer));
}

/// The refusals of `name_contains` and where they come among the others: the parse of the
/// query first, then a log that is not running (503), then the range, then the filters, and
/// a log that still opens after them (503). Break: check the filters before the store, and
/// the absent log answers 400.
#[cfg(debug_assertions)]
#[tokio::test]
async fn name_contains_is_refused_in_its_place() {
    let (_dir, router, _) = served();
    let long = format!("name_contains={}", "a".repeat(256));
    for (query, says) in [
        ("name_contains=", "name_contains takes part of a name"),
        (long.as_str(), "name_contains takes 255 characters at most"),
        ("name_contains=m%C3%BCnchen", "holds letters outside ASCII"),
        (
            "name_contains=a%20b",
            "holds a space or a control character",
        ),
        ("name_contains=a+b", "holds a space or a control character"),
        (
            "name_contains=a&name_contains=b",
            "each parameter of the query log comes once",
        ),
        ("from=2&to=1&name_contains=", "is after 1"),
    ] {
        let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/bad-request", "{query}: {body}");
        assert!(
            refused["detail"].as_str().unwrap().contains(says),
            "{query}: {body}"
        );
    }

    // No log running: 503 comes before the filter is read.
    let (_dir, mut state, _, _) = crate::testing::served();
    state.queries = None;
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, get("/api/queries?name_contains=")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/unavailable", "{body}");

    // A log that still starts: the filter is read first, so its 400 comes, and a good
    // filter gets the 503 of the start.
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let telemetry = with_unplaced_log(&mut state);
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    for (query, status, kind) in [
        (
            "name_contains=",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        (
            "name_contains=ads",
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/query-log-starting",
        ),
    ] {
        let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(answered, status, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], kind, "{query}: {body}");
    }
    // With both places held, the 429 comes before the 503 of the open, and a filter that
    // does not read still gets its 400.
    let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
        std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap()
    });
    for (query, status, kind) in [
        (
            "name_contains=ads",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
        (
            "name_contains=",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        (
            "qtype=AAAA",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
        (
            "qtype=AAAAA",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        // A read that takes no place does not wait for one: no filter. A `name` alone takes
        // one now, since no index holds the name.
        (
            "",
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/query-log-starting",
        ),
        (
            "name=ads.example",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
    ] {
        let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(answered, status, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], kind, "{query}: {body}");
    }
    drop(held);
    drop((telemetry, writer));
}

/// Which reads of `GET /api/queries` take a place, by the table of `Filter::scans`. With
/// both places held, each read that scans waits `SCANNING_WAIT` and answers 429 `busy` with
/// `Retry-After: 1`. Each read that takes no place answers 200 meanwhile: nothing frees a
/// place, so it took none and waited for none. No index holds a name or a client, so `name`
/// alone and `client` alone take a place too. Breaks: give `qtype` no place, judge `client`
/// alone by an index that is gone, judge a
/// `before` as the first page or an `after` by its filter alone, read `from`
/// or `to` as no range, or refuse at once, and a row fails.
#[tokio::test]
async fn which_reads_take_a_place() {
    let (_dir, state, _, _) = crate::testing::served();
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
        std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap()
    });
    let scans = [
        "name=two.example",
        "client=192.0.2.10",
        "client=192.0.2.10&order=asc",
        "qtype=AAAA",
        "rcode=SERVFAIL",
        "failure=true",
        "source=blocked",
        "policy=bypassed",
        "group=kids",
        "client_name=laptop",
        "name_contains=two",
        "name=example&subtree=true",
        "name=two.example&client=192.0.2.10",
        "client=192.0.2.10&qtype=A",
        "sort=duration",
        "sort=duration&client=192.0.2.10",
        "sort=duration&order=asc&name=two.example",
        "after=v1.0&qtype=AAAA",
        "after=v1.0&name=absent.example",
        "after=v1.0&client=198.51.100.1",
        "after=v1.0&from=1",
        "after=v1.0&to=5",
        "after=v1.1099511627776&rcode=SERVFAIL",
        // A `before` with a ceiling below every row, made by hand, one far above them, and one
        // as a walk makes it. Each takes a place, whatever its filter.
        "before=v1.9223372036854775807.9223372036854775807.0",
        "before=v1.2000.2.9223372036854775807",
        "before=v1.2000.2.2&client=192.0.2.10",
    ];
    let waiting: Vec<_> = scans
        .iter()
        .map(|query| {
            let router = router.clone();
            let request = get(&format!("/api/queries?{query}"));
            tokio::spawn(async move {
                let started = tokio::time::Instant::now();
                let response = router.oneshot(request).await.unwrap();
                (response, started.elapsed())
            })
        })
        .collect();
    for query in [
        "",
        "from=1500&to=2500",
        "after=v1.0",
        "after=v1.0&from=0",
        "after=v1.1099511627776",
        "after=v1.0&sort=duration&order=asc",
    ] {
        let path = format!("/api/queries?{query}");
        tokio::time::timeout(LOG_OUTER, page_of(&router, &path))
            .await
            .expect("a read with no place answers at once");
    }
    for (query, waiting) in scans.iter().zip(waiting) {
        let (response, waited) = tokio::time::timeout(LOG_OUTER, waiting)
            .await
            .expect("each read answers within its wait")
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{query}");
        assert!(waited >= crate::SCANNING_WAIT, "{query}: {waited:?}");
        assert_eq!(response.headers()[header::RETRY_AFTER], "1", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(refused["type"], "/problems/busy", "{query}");
        assert_eq!(
            refused["detail"],
            "2 reads of the query log that its indexes do not answer alone run at once, and \
                 this read got no place within 1 second. Try again in a second",
            "{query}"
        );
    }
    drop(held);
    assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
}

/// Counts, on this thread, the lines of the route that say a read waits for a place. A test
/// on the runtime of one thread sees each such line of its handlers, written as the read
/// joins the queue of the places.
fn waits_seen() -> (
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tracing::subscriber::DefaultGuard,
) {
    use tracing_subscriber::layer::SubscriberExt as _;
    struct Waits(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    struct Message(bool);
    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0 |= field.name() == "message"
                && format!("{value:?}") == "a read of the query log waits for a place";
        }
    }
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Waits {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut message = Message(false);
            event.record(&mut message);
            if message.0 {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
    // The second dispatcher of `capture`, so a callsite met first on another thread is
    // still asked.
    drop(crate::testing::capture());
    let seen = std::sync::Arc::default();
    let subscriber = tracing_subscriber::registry().with(Waits(std::sync::Arc::clone(&seen)));
    (seen, tracing::subscriber::set_default(subscriber))
}

/// Wait until `seen` reaches `count`, up to `LOG_OUTER`.
async fn reached(seen: &std::sync::atomic::AtomicUsize, count: usize) {
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while seen.load(std::sync::atomic::Ordering::SeqCst) < count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{count} reads never waited"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The reads that wait for a place get one in the order that they came, as places are freed one
/// at a time: an older waiter, then a page, then the count of new rows of the same filter. Each
/// is in the queue before a place is freed, and two places held by the test between them show
/// the order. A read that gave up left the queue and took no place, and every place comes back.
/// Breaks: refuse at once where no place is free, and the older read answers 429. Give `qtype`
/// no place, as an earlier change did, and the first read answers 200.
#[tokio::test]
async fn a_read_waits_its_turn_for_a_place() {
    let (waits, _seen) = waits_seen();
    let (_dir, state, _, _) = crate::testing::served();
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let one = std::sync::Arc::clone(&scanning)
        .try_acquire_owned()
        .unwrap();
    let two = std::sync::Arc::clone(&scanning)
        .try_acquire_owned()
        .unwrap();

    let gave_up = call(&router, get("/api/queries?qtype=AAAA"));
    let (status, _) = tokio::time::timeout(LOG_OUTER, gave_up)
        .await
        .expect("the read answers within its wait");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(waits.load(std::sync::atomic::Ordering::SeqCst), 1);

    let read = |path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(path)).await.0 })
    };
    // A place of the test, in the queue: polled once, it waits.
    let queued = || Box::pin(std::sync::Arc::clone(&scanning).acquire_owned());
    let zero = std::time::Duration::ZERO;
    let older = read("/api/queries?rcode=SERVFAIL");
    reached(&waits, 2).await;
    let mut between = queued();
    let polled = tokio::time::timeout(zero, between.as_mut()).await;
    assert!(polled.is_err(), "a place was free");
    let page = read("/api/queries?qtype=AAAA&limit=1");
    reached(&waits, 3).await;
    let mut last = queued();
    let polled = tokio::time::timeout(zero, last.as_mut()).await;
    assert!(polled.is_err(), "a place was free");
    let count = read("/api/queries?qtype=AAAA&after=v1.0");
    reached(&waits, 4).await;

    drop(one);
    let between = tokio::time::timeout(LOG_OUTER, between)
        .await
        .expect("the older read ends, and its place comes to the test")
        .unwrap();
    assert_eq!(older.await.unwrap(), StatusCode::OK);
    assert!(
        !page.is_finished(),
        "the page went before the place of the test"
    );
    drop(between);
    let last = tokio::time::timeout(LOG_OUTER, last)
        .await
        .expect("the page ends, and its place comes to the test")
        .unwrap();
    assert_eq!(page.await.unwrap(), StatusCode::OK);
    assert!(
        !count.is_finished(),
        "the count went before the place of the test"
    );
    drop(last);
    let counted = tokio::time::timeout(LOG_OUTER, count).await;
    assert_eq!(counted.expect("the count answers").unwrap(), StatusCode::OK);
    assert_eq!(scanning.available_permits(), 1);
    drop(two);
    assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
}

/// Two reads that scan hold both places while they read, on real jobs of the reads that wait at
/// their start: one with a filter that once took no place, and one with `name_contains`. A
/// third waits and is refused. A caller that goes away keeps its place until its read ends: the
/// job of the read is not stopped. Breaks: drop the place before the read, and a place is free
/// while the jobs hold; give `qtype` no place, and the third read answers.
#[cfg(debug_assertions)]
#[tokio::test]
async fn reads_hold_their_places_while_they_read() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let store = state.queries.clone().expect("a query log");
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let gate = std::sync::Arc::new(query_log::testing::hold_reads(&store));

    let read = |path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(path)).await })
    };
    let typed = read("/api/queries?qtype=AAAA");
    let named = read("/api/queries?name_contains=ads");
    // The wait of the hold blocks, so it runs off the thread that runs the handlers.
    let reached = tokio::task::spawn_blocking({
        let gate = std::sync::Arc::clone(&gate);
        move || gate.until_held(2, LOG_OUTER)
    });
    assert!(
        reached.await.unwrap(),
        "the two reads did not reach their hold"
    );
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while scanning.available_permits() > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a read took no place"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let third = call(&router, get("/api/queries?rcode=SERVFAIL"));
    let (status, body) = tokio::time::timeout(LOG_OUTER, third)
        .await
        .expect("the third read answers within its wait");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

    typed.abort();
    assert!(typed.await.unwrap_err().is_cancelled());
    assert_eq!(scanning.available_permits(), 0);

    // The last holder of the hold lets both reads go on.
    drop(gate);
    let (status, body) = tokio::time::timeout(LOG_OUTER, named)
        .await
        .expect("the read answers")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while scanning.available_permits() < crate::SCANNING_AT_ONCE {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(writer);
}

/// A redaction asked while the log has no place yet clears nothing: the rows that waited for the
/// start keep their names once it runs. Break: a route that waits for the start, which answers
/// after it and clears the names.
#[tokio::test]
async fn a_redaction_while_the_log_opens_clears_nothing() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let mut telemetry = with_unplaced_log(&mut state);
    // A row made before the first generation keeps no name, so the privacy comes first.
    telemetry.store.set_privacy(query_log::Privacy::STORE_ALL);
    for at in [1_000, 2_000] {
        telemetry
            .log
            .record_stamped(query_log::testing::row(query_log::QueryFacts {
                name: Some(query_log::testing::name("www.example.com.")),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
    }
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, redaction()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/query-log-starting", "{body}");
    place_log(&mut telemetry, root.path());
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    wait_for_rows(&router, 2).await;
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert!(
        rows.iter().all(|row| row["name"] == "www.example.com."),
        "{body}"
    );
    drop((telemetry, writer));
}

/// A redaction that the log of segments refuses for its room answers 507 `no-room`, says that
/// nothing was cleared, and names no path of a file. Break: answer the refusal through
/// `Problem::storage`, and the status is 500.
#[tokio::test]
async fn a_redaction_without_room_answers_no_room() {
    let answer = super::redact_refused(&query_log::flow::RedactError::NoRoom);
    assert_eq!(answer.status(), StatusCode::INSUFFICIENT_STORAGE);
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    let refused: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(refused["type"], "/problems/no-room", "{refused}");
    let detail = refused["detail"].as_str().unwrap();
    assert!(detail.contains("Nothing was cleared"), "{detail}");
    assert!(!detail.contains('/'), "{detail}");
}

/// A redaction of `client` before the switches of privacy are read answers 503
/// `privacy-not-read`, which says that nothing was cleared. The store sets the switches before
/// its start, so a route meets it only on a fault. The document declares the type on the 503 of
/// the route. Breaks: answer the refusal through `Problem::storage`, and the status is 500.
/// Leave the type out of the declaration, and the document does not name it.
#[tokio::test]
async fn a_redaction_of_clients_before_the_privacy_settings_answers_privacy_not_read() {
    let answer = super::redact_refused(&query_log::flow::RedactError::PrivacyNotRead);
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    let refused: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(refused["type"], "/problems/privacy-not-read", "{refused}");
    let detail = refused["detail"].as_str().unwrap();
    assert!(detail.contains("Nothing was cleared"), "{detail}");
    assert!(detail.contains("report this"), "{detail}");

    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    let declared =
        document["paths"]["/api/queries/redact"]["post"]["responses"]["503"]["description"]
            .as_str()
            .unwrap_or_default();
    assert!(declared.contains("`privacy-not-read`"), "{declared}");
}

/// A redaction of `client` through the route, on a log whose switches of privacy are unread, as
/// a fault would leave them: 503 `privacy-not-read`, from the refusal of the flow. Once a reload
/// sets the privacy, the same redaction clears the column and answers 200. Break: answer the
/// refusal of the flow through `Problem::storage`, and the status is 500.
// The place with no privacy is test support of a debug build alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_redaction_of_clients_on_a_log_with_unread_privacy_answers_privacy_not_read() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let mut running = with_unplaced_log(&mut state);
    query_log::testing::make_part(root.path());
    running.placer.place_with_privacy_unread(
        query_log::Asked::disk(root.path(), query_log::Retention::default()),
        false,
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as query_log::Hold))),
    );
    assert_eq!(settled(&running.store).await, query_log::Lifecycle::Ready);
    query_log::testing::until_ready(&running.store);
    let router = crate::testing::router(state, crate::Door::Socket);
    let clients = || {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"client"}"#))
            .unwrap()
    };
    let (status, body) = call(&router, clients()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/privacy-not-read", "{body}");
    running.store.set_privacy(query_log::Privacy::STORE_ALL);
    let (status, body) = call(&router, clients()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    drop((running, writer));
}

/// After a start that failed, each route of the query log answers the 503 of a log that is
/// not running, and not a 500. The control is the same routes on a log that opened. Break:
/// `Off` answered as `storage`, and 500.
#[tokio::test]
async fn the_query_log_routes_answer_unavailable_after_a_failed_open() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let opened = crate::testing::router(state.clone(), crate::Door::Socket);
    for (status, _) in log_answers(&opened).await {
        assert_eq!(status, StatusCode::OK);
    }

    // A state root whose `telemetry` is a file, where the tree of the log belongs.
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("telemetry"), b"not a tree, not at all").unwrap();
    let mut telemetry = with_unplaced_log(&mut state);
    place_log(&mut telemetry, root.path());
    assert_eq!(
        settled(&telemetry.store).await,
        query_log::Lifecycle::Failed
    );
    let router = crate::testing::router(state, crate::Door::Socket);
    for (status, kind) in log_answers(&router).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "/problems/unavailable");
    }
    drop((telemetry, writer));
}

/// A redaction clears the column in the rows already written, keeps the rows,
/// and says how many changed.
#[tokio::test]
async fn a_redaction_clears_the_old_rows() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let ask = |body: &str| {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    let (status, body) = call(&router, ask(r#"{"column":"name"}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let done: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(done["column"], "name");
    assert_eq!(done["rows"], 2);
    assert_eq!(done["still_carried"], 0);

    // The rows are still there, without the name, and the client is untouched:
    // the two are separate decisions.
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    assert!(rows.iter().all(|row| row.get("name").is_none()), "{body}");
    assert!(
        rows.iter().all(|row| row["client"] == "192.0.2.7"),
        "{body}"
    );
    assert!(
        rows.iter().all(|row| row["client_name"] == "kids-tablet"),
        "{body}"
    );
    assert!(rows.iter().all(|row| row["via"] == "10.0.0.5"), "{body}");
    drop(writer);
}

/// An operator clears a column, because the log is theirs to manage. Asking for the
/// client clears the address and the client name, which are one fact in two columns.
#[tokio::test]
async fn an_operator_can_clear_the_client_column() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"client"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let done: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(done["column"], "client");
    assert_eq!(done["rows"], 2);

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.get("client").is_none()), "{body}");
    // Both columns of the one fact, because a row that kept `kids-tablet` still says
    // which machine asked.
    assert!(rows.iter().all(|row| row.get("via").is_none()), "{body}");
    assert!(
        rows.iter().all(|row| row.get("client_name").is_none()),
        "{body}"
    );
    assert!(
        rows.iter().all(|row| row.get("client_group").is_none()),
        "{body}"
    );
    // The name is a separate decision and it is still there.
    assert!(rows.iter().all(|row| row["name"].is_string()), "{body}");
    drop(writer);
}

/// The upstream of a forwarded row comes back in its `Query`, and `name` covers it: turning
/// names off counts a row that holds an upstream alone as still carrying a name, and the
/// redaction of `name` clears it. Breaks: leave the upstream out of `carrying`, and the count
/// is 2. Leave it out of the redaction, and the row keeps it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_upstream_comes_back_and_the_name_covers_it() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    // A third row with an upstream and no name, which only the upstream makes a row that
    // carries a name.
    state
        .query_log
        .as_ref()
        .expect("a query log")
        .record_stamped(query_log::testing::row(query_log::QueryFacts {
            upstream: Some(query_log::testing::upstream("192.0.2.54:53")),
            ..query_log::testing::facts(3_000, 1, 0, query_log::Source::Forwarded)
        }));
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 3).await;
    // A flush puts the third row in a frame on the disk, so it counts in what the log carries.
    #[cfg(debug_assertions)]
    writer.step(query_log::flow::FLUSH_EVERY);

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    let upstream_of = |name: &str| {
        rows.iter()
            .find(|row| row["name"] == name)
            .and_then(|row| row.get("upstream").cloned())
    };
    assert_eq!(
        upstream_of("two.example."),
        Some(serde_json::json!("192.0.2.53:53"))
    );
    assert_eq!(upstream_of("one.example."), None, "{body}");

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still[0]["column"], "name");
    assert_eq!(still[0]["rows"], 3, "{body}");

    let redact = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap();
    let (status, body) = call(&router, redact).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 3, "{body}");
    assert!(
        rows.iter().all(|row| row.get("upstream").is_none()),
        "{body}"
    );
    drop(writer);
}

/// Keeping is the default: turning a setting off says what is still there and
/// changes nothing about the rows.
#[tokio::test]
async fn keeping_is_what_happens_without_a_redaction() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    call(&router, patch(r#"{"store_names":false}"#)).await;

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    assert!(
        rows.iter().all(|row| row["name"].is_string()),
        "turning the setting off erased the past: {body}"
    );
    drop(writer);
}

/// An hour counted with `store_names` off holds blocks and no names, so the list of the most
/// blocked says `exact: false` and puts those blocks in `other`. The hour comes after
/// `names_since`, so `names_missing` says it too.
#[cfg(debug_assertions)]
#[tokio::test]
async fn top_blocked_is_not_exact_after_an_hour_counted_with_names_off() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    // The hour of the fixture closes with its names, as the writer closes it at its end.
    writer.close_hour();

    call(&router, patch(r#"{"store_names":false}"#)).await;
    // A new hour, after the hour of the fixture.
    log.record_stamped(query_log::testing::row(query_log::testing::facts(
        3_600_000 + 1_500,
        1,
        0,
        query_log::Source::Blocked,
    )));
    writer.close_hour();

    let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(blocked["exact"], false, "{body}");
    assert_eq!(
        blocked["names"],
        serde_json::json!([
            {"key": "one.example.", "blocked": 1},
            {"key": "other", "blocked": 1}
        ]),
        "{body}"
    );
    assert_eq!(blocked["names_missing"], true, "{body}");
    drop(writer);
}

/// A column this build does not know is refused, and a viewer cannot clear
/// anything.
#[tokio::test]
async fn a_redaction_is_checked_and_needs_a_role_that_writes() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);

    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"qtype"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    drop(writer);

    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    drop(writer);
}

/// A body of `GET /api/queries` that its client holds keeps the lease of its read, chunk by
/// chunk, so a redaction waits for it: the lease is out while the client holds the body and its
/// first chunk, and goes once it drops them. Break: copy the chunks of the page into one buffer
/// in the handler, and the lease goes before the client has the bytes.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_page_that_its_client_holds_keeps_the_lease_of_its_read() {
    use http_body_util::BodyExt as _;
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let store = state.queries.clone().expect("a query log");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    assert_eq!(query_log::testing::leases(&store), Some(0));
    let answer = router.clone().oneshot(get("/api/queries")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let mut body = answer.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(first.starts_with(b"{"), "{first:?}");
    assert!(
        query_log::testing::leases(&store).unwrap() > 0,
        "the body that the client holds holds no lease"
    );
    drop((first, body));
    assert!(
        crate::testing::within(LOG_OUTER, || query_log::testing::leases(&store) == Some(0)).await,
        "the lease stayed after the client dropped the body"
    );
    drop(writer);
}

/// Each refusal of a read of the log or of its stats gives its status, its word and its
/// `Retry-After`: a table over the variants, and the answers of a log that cannot read now.
/// Break: answer a read while a redaction runs as `storage`, and its status is 500.
// The fault of a test is test support of a debug build alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn each_refusal_of_the_log_has_its_status_its_word_and_its_retry() {
    use super::super::log_answers::{read_error, stats_error, unready};
    use query_log::{Busy, ReadError, StatsError, Unready};
    let cases = [
        (
            read_error(&ReadError::Clearing),
            503,
            "still-clearing",
            true,
        ),
        (
            read_error(&ReadError::Busy(Busy::Threads)),
            429,
            "busy",
            true,
        ),
        (read_error(&ReadError::Busy(Busy::Cache)), 429, "busy", true),
        (
            read_error(&ReadError::Busy(Busy::NoProgress)),
            429,
            "busy",
            true,
        ),
        (
            read_error(&ReadError::Refused(String::from("x"))),
            400,
            "bad-cursor",
            false,
        ),
        (
            read_error(&ReadError::Fault(query_log::testing::fault_ended())),
            503,
            "unavailable",
            false,
        ),
        (
            stats_error(&StatsError::Clearing),
            503,
            "still-clearing",
            true,
        ),
        (stats_error(&StatsError::Busy), 429, "busy", true),
        (
            stats_error(&StatsError::Range),
            400,
            "range-too-long",
            false,
        ),
        (
            stats_error(&StatsError::Refused(String::from("x"))),
            400,
            "bad-request",
            false,
        ),
        (
            unready(Unready::Starting, "x"),
            503,
            "query-log-starting",
            false,
        ),
        (unready(Unready::Off(None), "x"), 503, "unavailable", false),
    ];
    for (answer, status, word, retry) in cases {
        assert_eq!(answer.status().as_u16(), status, "{word}");
        assert_eq!(
            answer
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_some(),
            retry,
            "{word}"
        );
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["type"], format!("/problems/{word}"), "{problem}");
    }
}

/// A redaction while a client holds a page: the job waits for the lease of that read, so the
/// redaction answers 503 `still-clearing` at the bound of a write, with the job in its detail,
/// and a page meanwhile answers 503 `still-clearing` with `Retry-After`. Once the client drops
/// the body, the job ends, and a page answers 200 with no name. Break: copy the chunks of the
/// page into one buffer in the handler, and the redaction ends at once with 200.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_redaction_waits_for_a_page_that_its_client_holds() {
    use http_body_util::BodyExt as _;
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    let answer = router.clone().oneshot(get("/api/queries")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let mut body = answer.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();

    let (status, refused) = call(&router, redaction()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    let refused: serde_json::Value = serde_json::from_str(&refused).unwrap();
    assert_eq!(refused["type"], "/problems/still-clearing", "{refused}");
    assert!(
        refused["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("in the job"),
        "{refused}"
    );
    let page = router.clone().oneshot(get("/api/queries")).await.unwrap();
    assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(page.headers()[axum::http::header::RETRY_AFTER], "1");

    drop((first, body));
    let began = std::time::Instant::now();
    loop {
        let (status, page) = call(&router, get("/api/queries")).await;
        if status == StatusCode::OK {
            let page: serde_json::Value = serde_json::from_str(&page).unwrap();
            let rows = page["rows"].as_array().unwrap();
            assert!(rows.iter().all(|row| row.get("name").is_none()), "{page}");
            break;
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{page}");
        assert!(began.elapsed() < LOG_OUTER, "the job did not end: {page}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    drop(writer);
}
