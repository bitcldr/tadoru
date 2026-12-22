//! The answers of a redaction: each refusal, the 200 of a job that ended, a record of the job
//! that is lost, and a request that the writer took at the end of the bound of a write.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(debug_assertions)]
use axum::http::StatusCode;
use query_log::flow::Cleared;
#[cfg(debug_assertions)]
use query_log::flow::RedactError;
use query_log::{Carried, Column, ReadError};
#[cfg(debug_assertions)]
use tadoru_core::Role;

#[cfg(debug_assertions)]
use super::tests::redaction;
#[cfg(debug_assertions)]
use crate::routes::tests::{LOG_OUTER, call, get, wait_for_rows};

/// The status, whether the answer has `Retry-After`, and the problem document of `answer`.
#[cfg(debug_assertions)]
async fn read(answer: axum::response::Response) -> (u16, bool, serde_json::Value) {
    let status = answer.status().as_u16();
    let retry = answer
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .is_some();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, retry, serde_json::from_slice(&body).unwrap())
}

/// Each refusal of a redaction gives its status, its word, its `Retry-After` and a detail that
/// says what happened: a table over every variant. A backup that holds the log is no running
/// redaction, and a request that the writer took at the end of the bound says that its outcome is
/// not known, with its job. The refusal of the name of a caller logs a line with no field that
/// could hold the name. Breaks: answer `Busy` as a running redaction, and its word is
/// `still-clearing`. Answer `Unsettled` as a refusal that cleared nothing.
#[cfg(debug_assertions)]
#[tokio::test]
async fn each_refusal_of_a_redaction_has_its_status_its_word_and_its_retry() {
    let (kept, _guard) = crate::testing::capture();
    let cases = [
        (RedactError::BadWho, 500, "storage", false, "refused"),
        (
            RedactError::PrivacyNotRead,
            503,
            "privacy-not-read",
            false,
            "Nothing was cleared",
        ),
        (
            RedactError::NoRoom,
            507,
            "no-room",
            false,
            "Nothing was cleared",
        ),
        (
            RedactError::TooMany,
            503,
            "still-clearing",
            true,
            "a redaction of the query log runs",
        ),
        (RedactError::Busy, 429, "busy", true, "Nothing was cleared"),
        (
            RedactError::Stopped,
            503,
            "unavailable",
            false,
            "nothing was cleared",
        ),
        (
            RedactError::Failed(String::from("a write failed")),
            500,
            "storage",
            false,
            "a write failed",
        ),
        (
            RedactError::Unsettled(query_log::testing::ticket(7, 1)),
            503,
            "still-clearing",
            false,
            "job 7 of a redaction",
        ),
    ];
    for (error, status, word, retry, said) in cases {
        let (got, retried, problem) = read(super::redact_refused(&error)).await;
        assert_eq!(got, status, "{error:?}: {problem}");
        assert_eq!(retried, retry, "{error:?}");
        assert_eq!(problem["type"], format!("/problems/{word}"), "{problem}");
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(said), "{error:?}: {detail}");
        if matches!(error, RedactError::Busy) {
            assert!(detail.contains("a backup"), "{detail}");
        }
        if matches!(error, RedactError::Unsettled(_)) {
            assert!(detail.contains("is not known"), "{detail}");
        }
    }
    let logged = kept.text();
    let line = logged
        .lines()
        .find(|line| line.contains("a redaction was refused for the name of its caller"))
        .unwrap_or_else(|| panic!("{logged}"));
    assert!(!line.contains('='), "a field in {line}");
}

/// The 200 of a job that ended: `at_least` is set where the count after it is a lower bound,
/// where that count did not read, and where the record of the job is lost, which also logs a
/// warning with the rows. Break: leave the lost record out of `at_least`, as before, and an exact
/// count of 0 with a lost record says nothing of it.
#[test]
fn the_answer_of_a_redaction_says_where_its_count_is_a_lower_bound() {
    let (kept, _guard) = crate::testing::capture();
    let kept_record = Cleared { record_lost: false };
    let lost_record = Cleared { record_lost: true };
    let cases = [
        (kept_record, Ok(Carried::Exact(0)), 0, false),
        (kept_record, Ok(Carried::Exact(1)), 1, false),
        (
            kept_record,
            Ok(Carried::AtLeast {
                rows: 2,
                files: Some(1),
            }),
            2,
            true,
        ),
        (kept_record, Err(ReadError::Clearing), 0, true),
        (lost_record, Ok(Carried::Exact(0)), 0, true),
    ];
    for (cleared, carried, still, at_least) in cases {
        let answer = super::redacted(Column::Name, cleared, 3, carried);
        assert_eq!(answer.rows, 3);
        assert_eq!(answer.still_carried, still, "{answer:?}");
        assert_eq!(answer.at_least, at_least, "{answer:?}");
    }
    let logged = kept.text();
    let warned: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("its record in the query log could not be written"))
        .collect();
    assert_eq!(warned.len(), 1, "{logged}");
    assert!(warned[0].contains("rows=3"), "{}", warned[0]);
    assert!(warned[0].contains("column=\"name\"") || warned[0].contains("column=name"));
}

/// A redaction whose record fails each try clears the column, and its 200 gives the rows that
/// the job cleared, from the result of the job, with `at_least`: no row of the part says that it
/// ran. The route logs the warning of the lost record. Break: leave the lost record out of
/// `at_least`, and the 200 says nothing of it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_redaction_whose_record_is_lost_gives_its_rows_as_a_lower_bound() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    query_log::testing::fail_redaction_records(&dir.path().join("state"), 3);
    let (status, body) = call(&router, redaction()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["rows"], 2, "{answer}");
    assert_eq!(answer["still_carried"], 0, "{answer}");
    assert_eq!(answer["at_least"], true, "{answer}");
    assert!(
        kept.text()
            .contains("its record in the query log could not be written"),
        "{}",
        kept.text()
    );
    drop(writer);
}

/// A request that the writer took and holds before the write of its job file, past the bound of
/// a write: the route answers at that one deadline with 503 `still-clearing` that says the
/// outcome is not known, never later with the bare 503 of the outer layer. A second request that
/// waits for its turn meanwhile gives up at its own deadline with 429 `busy`. Once the write goes
/// on, the job of the first request clears the column. Break: let a request that the writer took
/// wait for its write with no bound, and the first answer comes only once the gate opens.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_request_that_the_writer_took_answers_by_its_deadline() {
    let (dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    let gate = query_log::gate::Gate::hold(
        &dir.path().join("state"),
        query_log::gate::Point::RedactionWrite,
    )
    .unwrap();
    let began = std::time::Instant::now();
    let first = tokio::spawn({
        let router = router.clone();
        async move { call(&router, redaction()).await }
    });
    let gate = tokio::task::spawn_blocking(move || {
        assert!(gate.reached(LOG_OUTER), "the writer never took the request");
        gate
    })
    .await
    .unwrap();
    let second = tokio::spawn({
        let router = router.clone();
        async move { call(&router, redaction()).await }
    });
    let bound = crate::WRITE_TIMEOUT + std::time::Duration::from_secs(5);
    let (status, body) = tokio::time::timeout(bound, first)
        .await
        .expect("the first request did not answer by its deadline")
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(began.elapsed() < bound, "{:?}", began.elapsed());
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/still-clearing", "{problem}");
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("took this request"), "{detail}");
    assert!(detail.contains("is not known"), "{detail}");
    let (status, body) = tokio::time::timeout(bound, second)
        .await
        .expect("the second request did not answer by its deadline")
        .unwrap();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

    drop(gate);
    let began = std::time::Instant::now();
    loop {
        let (status, page) = call(&router, get("/api/queries")).await;
        if status == StatusCode::OK {
            let page: serde_json::Value = serde_json::from_str(&page).unwrap();
            let rows = page["rows"].as_array().unwrap();
            if rows.iter().all(|row| row.get("name").is_none()) {
                break;
            }
        }
        assert!(began.elapsed() < LOG_OUTER, "the job did not clear: {page}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    drop(writer);
}

/// A purge of `column` over HTTP.
#[cfg(debug_assertions)]
fn purge(column: &str) -> axum::http::Request<axum::body::Body> {
    crate::routes::tests::signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(format!(
            r#"{{"column":"{column}","purge":true}}"#
        )))
        .unwrap()
}

/// The body of a 200 of `path`.
#[cfg(debug_assertions)]
async fn read_ok(router: &axum::Router, path: &str) -> String {
    let (status, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

/// The rows of a page of the log.
#[cfg(debug_assertions)]
fn rows_of(body: &str) -> Vec<serde_json::Value> {
    let page: serde_json::Value = serde_json::from_str(body).unwrap();
    page["rows"].as_array().cloned().unwrap_or_default()
}

/// The question of a client that a purge clears, blocked, of `name` at `at`. The client has an
/// address, a name, a group and a peer that no other row holds.
#[cfg(debug_assertions)]
fn hushed(name: &str, at: i64) -> query_log::QueryRow {
    query_log::testing::row(query_log::QueryFacts {
        name: Some(query_log::testing::name(name)),
        client: Some(std::net::IpAddr::from([198, 51, 100, 77])),
        client_name: Some(query_log::testing::client("quiet-laptop")),
        client_group: Some(query_log::testing::group("quiet-group")),
        via: Some(std::net::IpAddr::from([203, 0, 113, 9])),
        ..query_log::testing::facts(at, 1, 0, query_log::Source::Blocked)
    })
}

/// The values of the client of [`hushed`].
#[cfg(debug_assertions)]
const CLIENT_VALUES: [&str; 4] = [
    "198.51.100.77",
    "quiet-laptop",
    "quiet-group",
    "203.0.113.9",
];

/// The questions that a top list of `body` counts: the `queries` of each rank of `top`, with
/// `other`, or the `blocked` of each name of `top-blocked`, with `other`.
#[cfg(debug_assertions)]
fn counted(body: &str) -> u64 {
    let list: serde_json::Value = serde_json::from_str(body).unwrap();
    let (entries, field) = match list.get("ranks") {
        Some(ranks) => (ranks, "queries"),
        None => (&list["names"], "blocked"),
    };
    entries
        .as_array()
        .expect("a list")
        .iter()
        .map(|entry| entry[field].as_u64().unwrap())
        .sum()
}

/// The page of `path` holds `rows` rows, and none names a value of `gone`.
#[cfg(debug_assertions)]
async fn page_holds(router: &axum::Router, path: &str, rows: usize, gone: &[&str]) -> String {
    let body = read_ok(router, path).await;
    assert_eq!(rows_of(&body).len(), rows, "{path}: {body}");
    for value in gone {
        assert!(!body.contains(value), "{value} in {path}: {body}");
    }
    body
}

/// A purge of the names, then one of the clients, leaves no value of them in any route that
/// reads the log, over a range that holds a past day, a closed hour and the open hour. The past
/// day holds a blocked question of a secret name and a secret client. Its segment then goes by
/// age, 31 days later, so the day takes its daily lists (`rounded_to_days`), as the hourly lists
/// of its segment went with it. Then the same client asks again, once in an hour that closes and
/// once in the open hour.
///
/// Each page has its count of rows before and after each purge. The plain page and
/// `sort=duration` hold both rows throughout. `name_contains` holds both and `name` holds one
/// until the purge of the names, then none. `client`, `client_name` and `group` hold both until
/// the purge of the clients, then none. Before the purges each page names the values of its rows.
/// After the purge of the names no page names a name, and each page with rows still names each
/// value of the client. After the purge of the clients no page names one either.
///
/// `top` of the domains and `top-blocked` name the three names before the purges, and none after.
/// `top` of the clients names the address until the purge of the clients, over the range and over
/// the past day alone. Each top takes the daily lists of the past day throughout, and each top of
/// the range counts the same questions after each purge as before. Break: the purge of the month files keeps the keys
/// of the purge in the daily lists, so `top` over the past day names the secret name.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_purge_leaves_no_value_in_any_route() {
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 24 * HOUR_MS;
    const ROUNDED: &str = r#""rounded_to_days":true"#;
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    log.record_stamped(hushed("hush-day.example.", writer.now_ms()));
    wait_for_rows(&router, 3).await;
    // The hourly lists of the hour go into the segment of the day.
    writer.close_hour();
    let day = format!("from=0&to={}", DAY_MS - 1);
    let top_day = read_ok(&router, &format!("/api/stats/top?kind=domains&{day}")).await;
    assert!(top_day.contains("hush-day"), "control: {top_day}");
    assert!(!top_day.contains("rounded_to_days"), "control: {top_day}");

    // Past the 30 days of retention: the segment of the day goes, and its daily lists stay.
    writer.step(std::time::Duration::from_millis(
        u64::try_from(31 * DAY_MS).unwrap(),
    ));
    let began = std::time::Instant::now();
    while !rows_of(&read_ok(&router, "/api/queries").await).is_empty() {
        assert!(began.elapsed() < LOG_OUTER, "the day never went by age");
        writer.step(query_log::flow::FLUSH_EVERY);
    }
    let top_day = read_ok(&router, &format!("/api/stats/top?kind=domains&{day}")).await;
    assert!(top_day.contains("hush-day"), "control: {top_day}");
    assert!(
        top_day.contains(ROUNDED),
        "the past day takes its daily lists: {top_day}"
    );
    let clients_day = format!("/api/stats/top?kind=clients&{day}");
    let body = read_ok(&router, &clients_day).await;
    assert!(body.contains(CLIENT_VALUES[0]), "control: {body}");
    assert!(body.contains(ROUNDED), "{body}");

    log.record_stamped(hushed("hush-closed.example.", writer.now_ms()));
    wait_for_rows(&router, 1).await;
    writer.close_hour();
    log.record_stamped(hushed("hush-open.example.", writer.now_ms()));
    wait_for_rows(&router, 2).await;
    writer.step(query_log::flow::FLUSH_EVERY);

    let range = format!("from=0&to={}", writer.now_ms());
    // Each page, with its rows before the purges, after the purge of the names, and after the
    // purge of the clients.
    let pages = [
        (format!("/api/queries?{range}"), [2, 2, 2]),
        (format!("/api/queries?{range}&sort=duration"), [2, 2, 2]),
        (
            format!("/api/queries?{range}&name_contains=hush"),
            [2, 0, 0],
        ),
        (
            format!("/api/queries?{range}&name=hush-open.example."),
            [1, 0, 0],
        ),
        (
            format!("/api/queries?{range}&client=198.51.100.77"),
            [2, 2, 0],
        ),
        (
            format!("/api/queries?{range}&client_name=quiet-laptop"),
            [2, 2, 0],
        ),
        (format!("/api/queries?{range}&group=quiet-group"), [2, 2, 0]),
    ];
    let tops = [
        format!("/api/stats/top?kind=domains&{range}"),
        format!("/api/stats/top-blocked?{range}"),
    ];
    let clients = format!("/api/stats/top?kind=clients&{range}");
    for (path, rows) in &pages {
        let body = page_holds(&router, path, rows[0], &[]).await;
        for value in ["hush-open"].iter().chain(&CLIENT_VALUES) {
            assert!(body.contains(value), "control: {value} in {path}: {body}");
        }
        if rows[0] == 2 {
            assert!(body.contains("hush-closed"), "control: {path}: {body}");
        }
    }
    let mut totals = Vec::new();
    for path in &tops {
        let body = read_ok(&router, path).await;
        assert!(body.contains(ROUNDED), "{path}: {body}");
        for value in ["hush-day", "hush-closed", "hush-open"] {
            assert!(body.contains(value), "control: {value} in {path}: {body}");
        }
        totals.push(counted(&body));
    }
    let body = read_ok(&router, &clients).await;
    assert!(body.contains(ROUNDED), "{clients}: {body}");
    assert!(
        body.contains(CLIENT_VALUES[0]),
        "control: {clients}: {body}"
    );
    totals.push(counted(&body));
    assert!(totals.iter().all(|total| *total > 0), "{totals:?}");
    // Each top of the range.
    let every_top: Vec<&String> = tops.iter().chain([&clients]).collect();

    let (status, body) = call(&router, purge("name")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (path, rows) in &pages {
        let body = page_holds(&router, path, rows[1], &["hush"]).await;
        if rows[1] > 0 {
            for value in CLIENT_VALUES {
                assert!(body.contains(value), "control: {value} in {path}: {body}");
            }
        }
    }
    for (path, total) in every_top.iter().zip(&totals) {
        let body = read_ok(&router, path).await;
        assert!(!body.contains("hush"), "{path}: {body}");
        assert!(body.contains(ROUNDED), "{path}: {body}");
        assert_eq!(counted(&body), *total, "{path}: {body}");
    }
    for path in [&clients, &clients_day] {
        let body = read_ok(&router, path).await;
        assert!(body.contains(CLIENT_VALUES[0]), "control: {path}: {body}");
    }

    let (status, body) = call(&router, purge("client")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut gone = vec!["hush"];
    gone.extend(CLIENT_VALUES);
    for (path, rows) in &pages {
        page_holds(&router, path, rows[2], &gone).await;
    }
    for (path, total) in every_top.iter().zip(&totals) {
        let body = read_ok(&router, path).await;
        for value in &gone {
            assert!(!body.contains(value), "{value} in {path}: {body}");
        }
        assert!(body.contains(ROUNDED), "{path}: {body}");
        assert_eq!(counted(&body), *total, "{path}: {body}");
    }
    let body = read_ok(&router, &clients_day).await;
    assert!(!body.contains(CLIENT_VALUES[0]), "{clients_day}: {body}");
    assert!(body.contains(ROUNDED), "{clients_day}: {body}");
    drop(writer);
}
