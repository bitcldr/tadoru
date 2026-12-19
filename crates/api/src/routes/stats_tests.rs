//! The tests of the stats routes: the hourly counts, the top lists and the bands of the time
//! taken, through the router, on a query log that the fixture fills. The last two hold `kept` and
//! `one_in`, which say how the rows behind the figures were kept, on a log that keeps one question
//! in N.

use std::collections::BTreeMap;
#[cfg(debug_assertions)]
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
// The tests of a debug build alone, which step the manual clock of the log, name these.
#[cfg(debug_assertions)]
use dns_proto::{Name, Rcode, RecordType};
#[cfg(debug_assertions)]
use query_log::{OneIn, Privacy, QueryCount, QueryFacts, QueryRow, Source};
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::super::ApiDoc;
#[cfg(debug_assertions)]
use super::super::tests::wait_for_rows;
use super::super::tests::{call, get, served};
use super::*;

/// The stats endpoints answer from the buckets, and a range that holds nothing
/// or a list nobody keeps is refused.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_stats_answer_from_the_buckets() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    // The clock of the log moves past the hour of the fixture, so the writer closes it.
    writer.close_hour();

    // The rows of the fixture are of the first hour of 1970, so the range names it.
    let (status, body) = call(&router, get("/api/stats/hourly?from=0&to=3600000")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
    let hours = hours.as_array().expect("hours");
    assert_eq!(hours.len(), 1, "{body}");
    assert_eq!(hours[0]["queries"], 2);
    // One of the two fixture rows is a blocked one, so the bucket counts it.
    assert_eq!(hours[0]["blocked"], 1);

    // Both rows of the fixture took 0 µs, so every figure is the band under 100 µs. The
    // hour is of 1970, so nothing is counting, and the band has its upper edge.
    let (status, body) = call(&router, get("/api/stats/latency")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let band = serde_json::json!({"from_us": 0, "to_us": 100});
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "answers": 2,
            "queries": 2,
            "since": 0,
            "counting": false,
            "behind": false,
            "p50": band,
            "p95": band,
            "p99": band,
        }),
        "{body}"
    );
    // A range before every hour has no figure and no `since`.
    let (status, body) = call(&router, get("/api/stats/latency?from=-7200000&to=-3600000")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"answers": 0, "queries": 0, "counting": false, "behind": false}),
        "{body}"
    );

    // The names reach back to the hour of the fixture, the first hour of 1970, which is 0.
    let (status, body) = call(&router, get("/api/stats/top?kind=domains")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let top: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(top["names_since"], 0, "{body}");
    assert_eq!(top["names_missing"], false, "{body}");
    let ranked = top["ranks"].as_array().expect("a list");
    assert_eq!(ranked.len(), 2, "{body}");
    assert_eq!(
        ranked
            .iter()
            .map(|rank| rank["queries"].as_u64().unwrap_or(0))
            .sum::<u64>(),
        2
    );

    // The blocked row of the fixture is the one blocked name, and the answer is exact.
    let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        blocked,
        serde_json::json!({
            "names": [{"key": "one.example.", "blocked": 1}],
            "exact": true,
            "names_since": 0,
            "names_missing": false,
            "kept": "all"
        }),
        "{body}"
    );
    // A range that holds no hour names nothing, and `names_since` is left out, not `null`.
    // Nothing of it is estimated, so it reads `kept: all`, with no `one_in`. Break: drop
    // `skip_serializing_if` from either answer.
    for (path, empty) in [
        (
            "/api/stats/top?kind=clients&from=1&to=2",
            serde_json::json!({"ranks": [], "names_missing": false, "kept": "all"}),
        ),
        (
            "/api/stats/top-blocked?from=1&to=2",
            serde_json::json!({"names": [], "exact": true, "names_missing": false, "kept": "all"}),
        ),
    ] {
        let (status, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer, empty, "{path}: {body}");
    }
    let (status, body) = call(&router, get("/api/stats/top-blocked?limit=abc")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("\"status\":400"), "{body}");
    // A limit of 0 lists no name, and the one blocked question is in `other`.
    let (status, body) = call(&router, get("/api/stats/top-blocked?limit=0")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        blocked["names"],
        serde_json::json!([{"key": "other", "blocked": 1}]),
        "{body}"
    );
    let (status, body) = call(&router, get("/api/stats/top-blocked?from=2000&to=1000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = call(&router, get("/api/stats/top?kind=nothing")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = call(&router, get("/api/stats/hourly?from=2000&to=1000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    drop(writer);
}

/// Both top lists are an object whose list is required and whose `names_since` is not, and
/// is never `null`. Break: drop `nullable = false` from either field.
#[test]
fn the_top_lists_are_objects_whose_names_since_can_be_absent() {
    use utoipa::PartialSchema as _;
    for (schema, list) in [
        (serde_json::to_value(TopList::schema()).unwrap(), "ranks"),
        (serde_json::to_value(TopBlocked::schema()).unwrap(), "names"),
    ] {
        let required = schema["required"].as_array().unwrap();
        assert!(required.contains(&serde_json::json!(list)), "{schema}");
        assert!(
            !required.contains(&serde_json::json!("names_since")),
            "{schema}"
        );
        let property = &schema["properties"]["names_since"];
        assert_eq!(property["type"], "integer", "{schema}");
        assert!(!property.to_string().contains("null"), "{property}");
    }
}

/// `names_missing` of a top list and of the most blocked names is always in the answer, a
/// boolean. Break: make it optional in either.
#[test]
fn the_top_lists_say_always_whether_names_are_missing() {
    use utoipa::PartialSchema as _;
    for schema in [TopList::schema(), TopBlocked::schema()] {
        let schema = serde_json::to_value(schema).unwrap();
        let required = schema["required"].as_array().unwrap();
        assert!(
            required.contains(&serde_json::json!("names_missing")),
            "{schema}"
        );
        assert_eq!(
            schema["properties"]["names_missing"]["type"], "boolean",
            "{schema}"
        );
    }
}

/// The hour that holds now is in the answer from the view of the open hour, before it closes,
/// and `counting` says so, in `GET /api/stats/hourly` and in `GET /api/stats/latency`. The
/// clock of the log moves only at a step of the test, so the hour stays open. Break: answer no
/// open hour, and the hour is absent.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_hour_that_holds_now_is_counting() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    // An hour of its own, after the hour of the fixture.
    writer.close_hour();
    let now = writer.now_ms();
    for _ in 0..3 {
        log.record_stamped(query_log::testing::row(query_log::testing::facts(
            now,
            1,
            0,
            query_log::Source::Forwarded,
        )));
    }
    wait_for_rows(&router, 5).await;
    // A flush puts the rows in the counts of the open hour, and the writer builds its view.
    writer.step(query_log::flow::FLUSH_EVERY);

    let (status, body) = call(&router, get(&format!("/api/stats/hourly?from=0&to={now}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
    let hour = now / HOUR_MS * HOUR_MS;
    let held = hours
        .as_array()
        .expect("hours")
        .iter()
        .find(|held| held["hour"] == hour)
        .unwrap_or_else(|| panic!("no hour {hour}: {body}"));
    assert_eq!(held["queries"], 3, "{body}");
    assert_eq!(held["counting"], true, "{body}");
    assert_eq!(held["behind"], false, "{body}");

    // The figures of the hour come from the same rows, and say that it is counting.
    let (status, body) = call(
        &router,
        get(&format!("/api/stats/latency?from={hour}&to={hour}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let figures: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(figures["answers"], 3, "{body}");
    assert_eq!(figures["queries"], 3, "{body}");
    assert_eq!(figures["since"], hour, "{body}");
    assert_eq!(figures["counting"], true, "{body}");
    assert_eq!(figures["behind"], false, "{body}");
    assert_eq!(figures["p99"]["to_us"], 100, "{body}");
    drop(writer);
}

/// A purge reaches the counts of the statistics at once, over HTTP. A blocked row of
/// `secret.example.` from 192.0.2.7 in an open hour of its own: `top?kind=domains`, `top-blocked`
/// and `top?kind=clients` list it from the view of that hour, with its count, and `hourly`
/// counts it. After a purge of `name`, the name reads are asked at once and list no name, while
/// the clients still list the address. After a purge of `client`, the clients list no address.
/// The question still counts in its hour, and once the hour closes, its sealed counts list
/// neither the name nor the address. Breaks: leave the view of the open hour as it was at the
/// purge, and the name comes back; purge the counts of the questions too, and the hour counts
/// nothing.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_purge_reaches_the_shared_count_of_the_statistics() {
    // Only this test, of a debug build alone, names this one.
    use super::super::tests::signed;
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    let read = |path: &'static str| {
        let router = router.clone();
        async move {
            let (status, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    // An hour of its own, after the hour of the fixture.
    writer.close_hour();
    let now = writer.now_ms();
    let hour = now / HOUR_MS * HOUR_MS;
    log.record_stamped(query_log::testing::row(query_log::QueryFacts {
        name: Some(query_log::testing::name("secret.example.")),
        client: Some(std::net::IpAddr::from([192, 0, 2, 7])),
        ..query_log::testing::facts(now, 1, 0, query_log::Source::Blocked)
    }));
    wait_for_rows(&router, 3).await;
    writer.step(query_log::flow::FLUSH_EVERY);
    // The questions of the hour of the row, from `hourly`.
    let questions = |body: &str| -> u64 {
        let hours: serde_json::Value = serde_json::from_str(body).unwrap();
        hours
            .as_array()
            .expect("hours")
            .iter()
            .find(|held| held["hour"] == hour)
            .and_then(|held| held["queries"].as_u64())
            .unwrap_or(0)
    };
    // The count of `wanted` in a top list, or none where the list does not hold it.
    let count_of = |body: &str, wanted: &str| -> Option<u64> {
        let list: serde_json::Value = serde_json::from_str(body).unwrap();
        let entries = list["ranks"]
            .as_array()
            .or_else(|| list["names"].as_array())
            .cloned()
            .unwrap_or_default();
        entries
            .iter()
            .find(|entry| entry.to_string().contains(wanted))
            .and_then(|entry| {
                entry["queries"]
                    .as_u64()
                    .or_else(|| entry["blocked"].as_u64())
            })
    };
    let purge = |column: &str| {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"column":"{column}","purge":true}}"#
            )))
            .unwrap()
    };
    for body in [
        read("/api/stats/top?kind=domains").await,
        read("/api/stats/top-blocked").await,
    ] {
        assert_eq!(
            count_of(&body, "secret.example."),
            Some(1),
            "control: {body}"
        );
    }
    let clients = read("/api/stats/top?kind=clients").await;
    // The two rows of the fixture come from the same address, in the hour before.
    assert_eq!(
        count_of(&clients, "192.0.2.7"),
        Some(3),
        "control: {clients}"
    );
    let hourly = format!("/api/stats/hourly?from={hour}&to={now}");
    let (_, body) = call(&router, get(&hourly)).await;
    assert_eq!(questions(&body), 1, "control: {body}");

    let (status, body) = call(&router, purge("name")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (domains, blocked) = tokio::join!(
        read("/api/stats/top?kind=domains"),
        read("/api/stats/top-blocked")
    );
    assert!(!domains.contains("secret"), "{domains}");
    assert!(!blocked.contains("secret"), "{blocked}");

    let clients = read("/api/stats/top?kind=clients").await;
    assert!(clients.contains("192.0.2.7"), "control: {clients}");
    let (status, body) = call(&router, purge("client")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let clients = read("/api/stats/top?kind=clients").await;
    assert!(!clients.contains("192.0.2.7"), "{clients}");
    let (_, body) = call(&router, get(&hourly)).await;
    assert_eq!(questions(&body), 1, "the question still counts: {body}");

    // The sealed counts of the hour, once it closed, hold neither the name nor the address.
    writer.close_hour();
    let range = format!("from={hour}&to={}", hour + HOUR_MS - 1);
    for path in [
        format!("/api/stats/top?kind=domains&{range}"),
        format!("/api/stats/top-blocked?{range}"),
        format!("/api/stats/top?kind=clients&{range}"),
    ] {
        let (status, body) = call(&router, get(&path)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert!(!body.contains("secret"), "{path}: {body}");
        assert!(!body.contains("192.0.2.7"), "{path}: {body}");
    }
    let (_, body) = call(&router, get(&hourly)).await;
    assert_eq!(
        questions(&body),
        1,
        "the sealed hour counts the question: {body}"
    );
    drop(writer);
}

/// A query of `GET /api/stats/top` or `GET /api/stats/hourly` that does not read is the problem
/// document that its OpenAPI text names, not the plain text 400 of the extractor, and a caller
/// with no credentials gets the 401 first. Break: take `Query<TopOf>` as it was, and the answer
/// is `text/plain`. A second: `Query<Hours>` as it was, the same.
#[tokio::test]
async fn a_bad_query_of_top_is_a_problem() {
    let (_dir, router, _) = served();
    for path in [
        "/api/stats/top?limit=abc",
        "/api/stats/top?limit=-1",
        "/api/stats/top?from=x",
        "/api/stats/top?to=1.5",
        "/api/stats/top?limit=1&limit=2",
        "/api/stats/top?kind=domains&kind=clients",
        "/api/stats/hourly?from=x",
        "/api/stats/hourly?to=1.5",
        "/api/stats/hourly?from=1&from=2",
        "/api/stats/latency?from=x",
        "/api/stats/latency?to=1.5",
        "/api/stats/latency?to=1&to=2",
        "/api/stats/latency?from=2000&to=1000",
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
    for path in [
        "/api/stats/top?limit=abc",
        "/api/stats/hourly?from=x",
        "/api/stats/latency?from=x",
    ] {
        let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(
            call(&router, bare).await.0,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
}

/// The document puts each parameter where the route reads it: a parameter of the path is a
/// placeholder of the path, and the rest are of the query. A route that takes its query as a
/// `Result`, to answer a problem document, hides from the document where the parameters are,
/// so its type names it. Break: leave `parameter_in` out of `TopOf`, and `kind` is a required
/// parameter of a path that has no placeholder for it.
#[test]
fn every_parameter_of_a_path_is_a_placeholder_of_it() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let paths = document["paths"].as_object().unwrap();
    for (path, operations) in paths {
        for (method, operation) in operations.as_object().unwrap() {
            let Some(parameters) = operation["parameters"].as_array() else {
                continue;
            };
            for parameter in parameters {
                if parameter["in"] == "path" {
                    let name = parameter["name"].as_str().unwrap();
                    assert!(
                        path.contains(&format!("{{{name}}}")),
                        "{method} {path}: {parameter}"
                    );
                }
            }
        }
    }
    for path in [
        "/api/stats/hourly",
        "/api/stats/top",
        "/api/stats/top-blocked",
        "/api/stats/latency",
    ] {
        for parameter in document["paths"][path]["get"]["parameters"]
            .as_array()
            .unwrap()
        {
            assert_eq!(parameter["in"], "query", "{path}: {parameter}");
            assert_eq!(parameter["required"], false, "{path}: {parameter}");
        }
    }
}

/// Each count of an hour that migration 15 added reaches the answer under its own name, from a
/// folded hour. No two counts of the hour are the same number, the transports and the old
/// counts included, so an answer that swaps two fields, or reads one column for another,
/// fails.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_hour_answers_its_devices_sources_failures_and_transports() {
    use query_log::Source;
    use tadoru_core::Transport;

    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);

    // An hour of its own, away from the two rows of the fixture, which the clock of the log is in.
    let hour = 5 * 3_600_000_i64;
    writer.step_to(hour);
    // (source, AA bit, code, how many). A REFUSED that the server wrote is `local` without
    // the AA bit and a failure. Seven SERVFAILs fail, so the failures are those and the one
    // REFUSED. A blocked REFUSED is not a failure, and an NXDOMAIN is not either.
    let kinds = [
        (Source::Local, true, 0, 1),
        (Source::Local, false, 5, 1),
        (Source::Forwarded, false, 0, 3),
        (Source::Recursed, false, 0, 4),
        (Source::Stale, false, 2, 5),
        (Source::Synthesized, false, 2, 2),
        (Source::Synthesized, false, 3, 4),
        (Source::Cache, false, 0, 49),
        (Source::Blocked, false, 5, 16),
    ];
    // 10 to 15 of the six, and 10 questions with no transport, so the sum of the transports
    // is less than the questions.
    let transports = [
        (Some(Transport::Udp), 10),
        (Some(Transport::Tcp), 11),
        (Some(Transport::Tls), 12),
        (Some(Transport::Https), 13),
        (Some(Transport::Quic), 14),
        (Some(Transport::Http3), 15),
        (None, 10),
    ]
    .into_iter()
    .flat_map(|(transport, many)| std::iter::repeat_n(transport, many));
    let rows = kinds
        .into_iter()
        .flat_map(|(source, aa, rcode, many)| std::iter::repeat_n((source, aa, rcode), many));
    let mut written = 0;
    for (at, ((source, aa, rcode), transport)) in (0..).zip(rows.zip(transports)) {
        // Ten questions of one named client from three addresses, which is one device, and
        // the rest of no name from eight addresses, which are eight.
        let (client_name, client) = if at < 10 {
            (Some(String::from("phone")), [192, 0, 2, 1 + at % 3])
        } else {
            (None, [198, 51, 100, 1 + at % 8])
        };
        log.record_stamped(query_log::testing::row(query_log::QueryFacts {
            client: Some(std::net::IpAddr::from(client)),
            client_name: (client_name).as_deref().map(query_log::testing::client),
            name: Some(query_log::testing::name("example.com.")),
            transport,
            authoritative: Some(aa),
            ..query_log::testing::facts(hour + i64::from(at), 1, rcode, source)
        }));
        written += 1;
    }
    assert_eq!(written, 85);
    writer.close_hour();

    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={hour}&to={hour}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
    let hours = hours.as_array().expect("hours");
    assert_eq!(hours.len(), 1, "{body}");
    let counted = &hours[0];
    let wanted = [
        ("queries", 85),
        ("devices", 9),
        ("authoritative", 1),
        ("local", 2),
        ("forwarded", 3),
        ("recursed", 4),
        ("stale", 5),
        ("synthesized", 6),
        ("failures", 8),
        // SERVFAIL alone, as before.
        ("failed", 7),
        ("cached", 49),
        ("blocked", 16),
    ];
    let transported = [
        ("udp", 10),
        ("tcp", 11),
        ("tls", 12),
        ("https", 13),
        ("quic", 14),
        ("h3", 15),
    ];
    // The fixture holds to what it claims: two fields that share a number hide a read of one
    // for the other.
    let mut numbers: Vec<u64> = wanted
        .iter()
        .chain(&transported)
        .map(|(_, want)| *want)
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(numbers.len(), wanted.len() + transported.len());
    for (field, want) in wanted {
        assert_eq!(counted[field], want, "{field}: {body}");
    }
    for (field, want) in transported {
        assert_eq!(
            counted["transports"][field], want,
            "transports.{field}: {body}"
        );
    }
    assert_eq!(
        counted["transports"].as_object().map(serde_json::Map::len),
        Some(6),
        "{body}"
    );
    drop(writer);
}

/// An hour that an older build counted has none of the counts of migration 15, and the answer
/// leaves each of them out rather than writing a null or a 0, which a chart reads as nobody
/// asking.
#[test]
fn an_hour_of_an_older_build_leaves_out_what_it_did_not_count() {
    let old = query_log::Hourly {
        hour: 3_600_000,
        queries: 4,
        blocked: 1,
        cached: 2,
        failed: 0,
        p50_us: 10,
        p95_us: 20,
        p99_us: 30,
        devices: None,
        breakdown: None,
        qtypes: None,
        rcodes: None,
        counting: false,
        behind: false,
        kept: query_log::Kept::All,
    };
    let answered = serde_json::to_value(Hour::from(old.clone())).unwrap();
    let mut fields: Vec<&str> = answered
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "behind", "blocked", "cached", "counting", "failed", "hour", "kept", "p50_us",
            "p95_us", "p99_us", "queries"
        ],
        "{answered}"
    );
    assert_eq!(answered["queries"], 4);

    // A count of 0 is a count, and is written: only a count that nobody made is left out.
    let zero = query_log::Hourly {
        devices: Some(0),
        breakdown: Some(query_log::Breakdown::default()),
        ..old
    };
    let answered = serde_json::to_value(Hour::from(zero)).unwrap();
    assert_eq!(answered["devices"], 0, "{answered}");
    assert_eq!(answered["forwarded"], 0, "{answered}");
    assert_eq!(answered["transports"]["quic"], 0, "{answered}");
}

/// `counting` and `behind` of an hour and of the figures of a range come from the read as they
/// are, and both are always in the answer, booleans. Break: answer `behind` from `counting`,
/// and the counted hour reads `true`. A second: make `behind` optional in either schema.
#[test]
fn behind_tells_an_hour_that_answers_its_bucket() {
    use utoipa::PartialSchema as _;
    let hour = |counting: bool, behind: bool| query_log::Hourly {
        hour: 3_600_000,
        queries: 1,
        blocked: 0,
        cached: 0,
        failed: 0,
        p50_us: 0,
        p95_us: 0,
        p99_us: 0,
        devices: None,
        breakdown: None,
        qtypes: None,
        rcodes: None,
        counting,
        behind,
        kept: query_log::Kept::All,
    };
    let latency = |counting: bool, behind: bool| query_log::Latency {
        answers: 0,
        queries: 0,
        since: None,
        counting,
        behind,
        p50: None,
        p95: None,
        p99: None,
    };
    for (counting, behind) in [(true, false), (true, true), (false, false)] {
        let answered = serde_json::to_value(Hour::from(hour(counting, behind))).unwrap();
        assert_eq!(
            (&answered["counting"], &answered["behind"]),
            (&serde_json::json!(counting), &serde_json::json!(behind)),
            "{answered}"
        );
        let answered = serde_json::to_value(Latency::from(latency(counting, behind))).unwrap();
        assert_eq!(
            (&answered["counting"], &answered["behind"]),
            (&serde_json::json!(counting), &serde_json::json!(behind)),
            "{answered}"
        );
    }
    for schema in [Hour::schema(), Latency::schema()] {
        let schema = serde_json::to_value(schema).unwrap();
        let required = schema["required"].as_array().unwrap();
        assert!(required.contains(&serde_json::json!("behind")), "{schema}");
        assert_eq!(
            schema["properties"]["behind"]["type"], "boolean",
            "{schema}"
        );
    }
}

/// The types and the codes of an hour are keyed by the names that `dns-proto` writes. The
/// remainder, and every key that names nothing, such as a -1 or a number past the codes that a
/// damaged file holds, are summed under `other`, so the counts still sum to the questions.
/// Breaks: key by the number, and `A` reads `1`; give a bad key its own number, and `-1`
/// stands beside `other`.
#[test]
fn the_types_and_codes_of_an_hour_are_named() {
    let tallied = |rows: &[(i64, u64)]| -> Vec<query_log::Tallied> {
        rows.iter()
            .map(|(key, queries)| query_log::Tallied {
                key: *key,
                queries: *queries,
            })
            .collect()
    };
    let types = named(
        &tallied(&[(1, 5), (28, 3), (65_280, 2), (-1, 2), (70_000, 1)]),
        type_name,
    );
    let want = |rows: &[(&str, u64)]| -> BTreeMap<String, u64> {
        rows.iter()
            .map(|(key, count)| ((*key).to_owned(), *count))
            .collect()
    };
    assert_eq!(
        types,
        want(&[("A", 5), ("AAAA", 3), ("TYPE65280", 2), ("other", 3)])
    );
    let codes = named(
        &tallied(&[(0, 4), (23, 1), (2, 6), (5_000, 2), (-1, 1)]),
        code_name,
    );
    assert_eq!(
        codes,
        want(&[
            ("NOERROR", 4),
            ("RCODE23", 1),
            ("SERVFAIL", 6),
            ("other", 3)
        ])
    );
}

/// A folded hour answers its types and codes by name, end to end. No two counts of the two
/// maps are the same number, so a map that reads the other list fails. 40 types in another
/// hour give 32 names and `other`, which sum to the questions. Breaks: read the codes into
/// `qtypes`; `LIMIT 33` in the state, and 34 keys come.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_hour_answers_its_types_and_codes_by_name() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    let hour = 7 * 3_600_000_i64;
    writer.step_to(hour);
    let types = [(1_u16, 8), (28, 4), (65_280, 3)];
    let codes = [(0_u16, 9), (2, 5), (23, 1)];
    let rows = types
        .iter()
        .flat_map(|(qtype, many)| std::iter::repeat_n(*qtype, *many))
        .zip(
            codes
                .iter()
                .flat_map(|(rcode, many)| std::iter::repeat_n(*rcode, *many)),
        );
    for (at, (qtype, rcode)) in (0..).zip(rows) {
        log.record_stamped(query_log::testing::row(query_log::testing::facts(
            hour + at,
            qtype,
            rcode,
            query_log::Source::Forwarded,
        )));
    }
    let wide = hour + 3_600_000;
    for qtype in 1..=40_u16 {
        for at in 0..(41 - qtype) {
            log.record_stamped(query_log::testing::row(query_log::testing::facts(
                wide + i64::from(qtype) * 100 + i64::from(at),
                qtype,
                0,
                query_log::Source::Forwarded,
            )));
        }
    }
    writer.close_hour();
    writer.close_hour();

    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={hour}&to={wide}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
    let hours = hours.as_array().expect("hours");
    assert_eq!(hours.len(), 2, "{body}");
    assert_eq!(
        hours[0]["qtypes"],
        serde_json::json!({"A": 8, "AAAA": 4, "TYPE65280": 3}),
        "{body}"
    );
    assert_eq!(
        hours[0]["rcodes"],
        serde_json::json!({"NOERROR": 9, "SERVFAIL": 5, "RCODE23": 1}),
        "{body}"
    );

    let listed = hours[1]["qtypes"].as_object().expect("the types");
    assert_eq!(listed.len(), 33, "{body}");
    // Types 33 to 40, 8 down to 1 each.
    assert_eq!(listed["other"], 36, "{body}");
    assert_eq!(listed["A"], 40, "{body}");
    assert_eq!(
        listed
            .values()
            .filter_map(serde_json::Value::as_u64)
            .sum::<u64>(),
        hours[1]["queries"].as_u64().unwrap_or_default(),
        "{body}"
    );
    drop(writer);
}

/// One answer of `GET /api/stats/hourly` covers 744 hours at most. Both ends are inside, so
/// the bound counts the starts of an hour that the range holds: from the start of an hour to
/// 743 hours later is 744 buckets and is read whole, and to 744 hours later is 745 and is
/// refused with `range-too-long` and words that name the limit. A start one millisecond after
/// the hour holds 744 starts up to 744 hours later, and is read. Breaks: bound the time
/// between the ends, as the first version did, and 745 buckets come; leave out the `+ 1` of
/// the count, and the same.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_hourly_range_holds_744_hours_at_most() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    let hour = 3_600_000_i64;
    // Hours after the hour of the fixture, one row in each of 745, each in the past of the clock
    // of the log, so each counts as a correction that the close of the open hour seals.
    let start = 2 * hour;
    writer.step_to(start + 746 * hour);
    for at in 0..=744 {
        log.record_stamped(query_log::testing::row(query_log::testing::facts(
            start + at * hour,
            1,
            0,
            query_log::Source::Forwarded,
        )));
    }
    writer.close_hour();

    let read = |from: i64, to: i64| {
        let router = router.clone();
        async move {
            let (status, body) = call(
                &router,
                get(&format!("/api/stats/hourly?from={from}&to={to}")),
            )
            .await;
            let value: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            (status, value, body)
        }
    };
    let (status, hours, body) = read(start, start + 743 * hour).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(hours.as_array().map(Vec::len), Some(744));

    let (status, problem, body) = read(start, start + 744 * hour).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(problem["type"], "/problems/range-too-long", "{body}");
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("744 hours (31 days) at most"), "{body}");
    assert!(detail.contains("holds 745"), "{body}");

    let (status, hours, body) = read(start + 1, start + 744 * hour).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(hours.as_array().map(Vec::len), Some(744));
    drop(writer);
}

/// A long range is read in parts. The 400 of `range-too-long` names where the next part
/// starts: the start of the hour after the hour of the `to` of the part before. The test
/// gives a `to` that is off the hour (the first part ends 30 minutes into hour 743), asks for
/// the second part where the detail says, and finds every hour from 0 to 800 once: none
/// omitted, none twice. Breaks: a next part named an hour and a half after the start of hour 743
/// (one hour after the `to`) leaves out hour 744; a next part named at the start of hour 743
/// repeats it. Both fail.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_parts_of_a_long_hourly_range_meet_without_a_gap_or_a_repeat() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    let hour = 3_600_000_i64;
    let half = hour / 2;
    // As above: hours in the past of the clock of the log, sealed by one close.
    let start = 2 * hour;
    writer.step_to(start + 802 * hour);
    for at in 0..=800 {
        log.record_stamped(query_log::testing::row(query_log::testing::facts(
            start + at * hour,
            1,
            0,
            query_log::Source::Forwarded,
        )));
    }
    writer.close_hour();
    let starts = |body: &str| -> Vec<i64> {
        let hours: serde_json::Value = serde_json::from_str(body).unwrap();
        hours
            .as_array()
            .expect("hours")
            .iter()
            .filter_map(|hour| hour["hour"].as_i64())
            .collect()
    };

    // The whole range ends off the hour, and is too long.
    let last = start + 800 * hour + half;
    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={start}&to={last}")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    let detail = problem["detail"].as_str().unwrap_or_default();
    let first_to = start + 743 * hour + half;
    let next = start + 744 * hour;
    assert!(detail.contains("holds 801"), "{body}");
    assert!(
        detail.contains(&format!("start the next part at {next},")),
        "{body}"
    );
    // The first part, with a `to` that is off the hour, as a caller may choose it.
    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={start}&to={first_to}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut seen = starts(&body);
    assert_eq!(seen.len(), 744, "{body}");
    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={next}&to={last}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    seen.extend(starts(&body));
    let every: Vec<i64> = (0..=800).map(|at| start + at * hour).collect();
    assert_eq!(seen, every);
    drop(writer);
}

/// With no `from`, `GET /api/stats/hourly` answers the 744 hours that end with the hour of
/// `to`: the hour 743 hours before it is in the answer, and the hours 744 and 746 hours before
/// it are not, though their buckets are there. The test gives a fixed `to` that is not on the
/// hour, so the clock crossing an hour cannot change the answer. Break: `from` 0 where it is
/// left out, as before, and the read is refused for its length.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_hourly_read_with_no_start_answers_the_last_31_days() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    let hour = 3_600_000_i64;
    // The rows are in the past of the clock of the log, within the five years of its counts. A
    // fixed `to` half an hour into an hour in the past, so the clock cannot move it.
    writer.step_to(760 * hour);
    let now = writer.now_ms();
    let to = now - now.rem_euclid(hour) - 10 * hour + hour / 2;
    for (back, qtype) in [(1, 1), (743, 28), (744, 2), (746, 15)] {
        log.record_stamped(query_log::testing::row(query_log::testing::facts(
            to - back * hour,
            qtype,
            0,
            query_log::Source::Forwarded,
        )));
    }
    writer.close_hour();

    let floor = |at: i64| at - at.rem_euclid(hour);
    let (status, body) = call(&router, get(&format!("/api/stats/hourly?to={to}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
    let starts: Vec<i64> = hours
        .as_array()
        .expect("hours")
        .iter()
        .filter_map(|hour| hour["hour"].as_i64())
        .collect();
    assert_eq!(starts, [floor(to - 743 * hour), floor(to - hour)], "{body}");

    let old = floor(to - 746 * hour);
    let (status, body) = call(
        &router,
        get(&format!("/api/stats/hourly?from={old}&to={old}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(&format!("\"hour\":{old}")), "{body}");
    drop(writer);
}

/// A viewer reads the stats, a stranger does not, and a server with no query log
/// says so rather than answering an empty list.
#[tokio::test]
async fn the_stats_need_credentials_and_a_log() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    for path in [
        "/api/stats/hourly",
        "/api/stats/top",
        "/api/stats/top-blocked",
        "/api/stats/latency",
    ] {
        assert_eq!(call(&router, get(path)).await.0, StatusCode::OK, "{path}");
        let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(
            call(&router, bare).await.0,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }

    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.queries = None;
    let router = crate::testing::router(state, crate::Door::Socket);
    assert_eq!(
        call(&router, get("/api/stats/hourly")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        call(&router, get("/api/stats/top-blocked")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        call(&router, get("/api/stats/latency")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// Hours of the first day of 1970, past the hour of the two rows of the fixture.
#[cfg(debug_assertions)]
const H10: i64 = 10 * HOUR_MS;
#[cfg(debug_assertions)]
const H11: i64 = 11 * HOUR_MS;
#[cfg(debug_assertions)]
const H12: i64 = 12 * HOUR_MS;

#[cfg(debug_assertions)]
async fn read(router: &axum::Router, path: &str) -> serde_json::Value {
    let request = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[cfg(debug_assertions)]
fn facts(at: i64) -> QueryFacts<'static> {
    QueryFacts {
        name: Some(Name::from_text("host.example.").unwrap()),
        elapsed: Duration::from_micros(100),
        ..QueryFacts::new(
            tadoru_core::UnixMillis::new(at),
            Some(RecordType::A),
            Rcode::NOERROR,
            Source::Forwarded,
        )
    }
}

/// `kept` and `one_in` of a top list, `one_in` as `None` where the answer leaves it out.
#[cfg(debug_assertions)]
fn state_of(answer: &serde_json::Value) -> (String, Option<u64>) {
    let kept = answer["kept"]
        .as_str()
        .expect("kept is a string")
        .to_owned();
    let one_in = answer
        .as_object()
        .expect("an object")
        .get("one_in")
        .map(|n| n.as_u64().expect("a number"));
    (kept, one_in)
}

/// A log that kept one in 10 in H10, every row in H11, and no row in H12, which holds counts
/// alone: each top list and each hour says so, and `one_in` is there only beside `kept: one_in`.
/// The bands of the time taken carry no field. Break: answer `one_in` for every state, and the
/// state `all` holds one.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_stats_answers_say_how_their_rows_were_kept() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    // The three hours are in the past of the clock of the log, sealed by one close.
    writer.step_to(H12 + 2 * HOUR_MS);
    for at in [H10 + 1, H10 + 11] {
        log.record_stamped(QueryRow::new(facts(at), Privacy::STORE_ALL).kept_one_in(OneIn::of(10)));
        for step in 1..10 {
            log.count(QueryCount::new(&facts(at + step), Privacy::STORE_ALL));
        }
    }
    log.record_stamped(QueryRow::new(facts(H11 + 1), Privacy::STORE_ALL).kept_one_in(OneIn::EVERY));
    for step in 1..4 {
        log.count(QueryCount::new(&facts(H12 + step), Privacy::STORE_ALL));
    }
    writer.close_hour();
    let router = crate::testing::router(state, crate::Door::Socket);

    for (from, to, expected) in [
        (H10, H10, (String::from("one_in"), Some(10))),
        (H11, H11, (String::from("all"), None)),
        (H12, H12, (String::from("counts_alone"), None)),
        (H10, H11, (String::from("mixed"), None)),
        (H10, H12, (String::from("mixed"), None)),
    ] {
        for route in ["top?kind=domains&", "top-blocked?"] {
            let answer = read(&router, &format!("/api/stats/{route}from={from}&to={to}")).await;
            assert_eq!(state_of(&answer), expected, "{route} {from} {to}: {answer}");
        }
    }

    let hours = read(&router, &format!("/api/stats/hourly?from={H10}&to={H12}")).await;
    let hours: Vec<(i64, (String, Option<u64>))> = hours
        .as_array()
        .expect("hours")
        .iter()
        .map(|hour| (hour["hour"].as_i64().unwrap(), state_of(hour)))
        .collect();
    assert_eq!(
        hours,
        [
            (H10, (String::from("one_in"), Some(10))),
            (H11, (String::from("all"), None)),
            (H12, (String::from("counts_alone"), None)),
        ]
    );

    let latency = read(&router, &format!("/api/stats/latency?from={H10}&to={H12}")).await;
    let latency = latency.as_object().expect("an object");
    assert!(
        !latency.contains_key("kept") && !latency.contains_key("one_in"),
        "{latency:?}"
    );
}

/// The schema says `kept` as a plain enumeration of four strings, always there, and `one_in` as a
/// whole number from 2 to 1000 that can be absent, on the three answers. Break: make `kept` an
/// `Option`, and it leaves the list of the required fields.
#[test]
fn the_schema_says_kept_as_four_strings_and_one_in_as_optional() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    assert_eq!(
        schemas["Kept"]["enum"],
        serde_json::json!(["all", "one_in", "mixed", "counts_alone"]),
        "{}",
        schemas["Kept"]
    );
    assert_eq!(schemas["Kept"]["type"], "string");
    for answer in ["TopList", "TopBlocked", "Hour"] {
        let schema = &schemas[answer];
        let required = schema["required"].as_array().expect("required fields");
        assert!(
            required.contains(&serde_json::json!("kept")),
            "{answer}: {schema}"
        );
        assert!(
            !required.contains(&serde_json::json!("one_in")),
            "{answer}: {schema}"
        );
        let one_in = &schema["properties"]["one_in"];
        assert_eq!(one_in["type"], "integer", "{answer}: {one_in}");
        assert_eq!(one_in["minimum"], 2, "{answer}: {one_in}");
        assert_eq!(one_in["maximum"], 1000, "{answer}: {one_in}");
    }
    assert!(schemas["Latency"]["properties"].get("kept").is_none());
}
