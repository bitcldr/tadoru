//! The answers of a redaction: each refusal, the 200 of a job that ended, a record of the job
//! that is lost, and a request that the writer took at the end of the bound of a write.

#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;
use query_log::flow::{Cleared, RedactError};
use query_log::{Carried, Column, ReadError};
use tadoru_core::Role;

use super::tests::redaction;
use crate::routes::tests::{LOG_OUTER, call, get, wait_for_rows};

/// The status, whether the answer has `Retry-After`, and the problem document of `answer`.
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
