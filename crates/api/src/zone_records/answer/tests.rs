use axum::http::HeaderMap;
use config::command::record_submit::{RECOVERY_LATER_BUILD, RECOVERY_OWED, store_answer};
use tadoru_core::CommandId;

use super::*;

/// The status, the headers and the body of an answer, read back.
async fn sent(answer: RecordChangeAnswer) -> (u16, HeaderMap, Vec<u8>) {
    let zone = zone::ZoneId::new("example-test").unwrap();
    let response = response_of(answer, &zone, true);
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, body.to_vec())
}

fn again(status: u16, rule: Option<&'static str>, retry_after: Option<u64>) -> RecordChangeAnswer {
    RecordChangeAnswer::Again {
        status,
        rule,
        detail: String::from("send it again"),
        retry_after,
        command: None,
    }
}

fn header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).map(|value| value.to_str().unwrap())
}

/// A stored answer goes out as its row keeps it: a change as JSON with its `ETag`, and a problem
/// as a problem with no `ETag`, the same octets each. `key-reused` goes out with its body.
#[tokio::test]
async fn a_stored_answer_goes_out_as_its_row_keeps_it() {
    let change = br#"{"command":"records:ab:cd","result":"applied"}"#.to_vec();
    let problem = br#"{"type":"/problems/not-in-journal","status":500}"#.to_vec();
    for (status, etag, body, kind) in [
        (200, Some("\"0f0f\""), change.clone(), "application/json"),
        (500, None, problem.clone(), "application/problem+json"),
        (404, None, problem.clone(), "application/problem+json"),
    ] {
        let stored = Stored {
            status,
            etag: etag.map(String::from),
            body: body.clone(),
        };
        let (got, headers, octets) = sent(RecordChangeAnswer::Stored(stored)).await;
        assert_eq!(got, status);
        assert_eq!(header(&headers, header::CONTENT_TYPE), Some(kind));
        assert_eq!(header(&headers, header::ETAG), etag);
        assert_eq!(octets, body, "byte for byte");
    }
    let reused = RecordChangeAnswer::KeyReused {
        command: CommandId::new("records:ab:cd").unwrap(),
        body: problem.clone(),
    };
    let (status, headers, octets) = sent(reused).await;
    assert_eq!((status, octets), (422, problem));
    assert_eq!(
        header(&headers, header::CONTENT_TYPE),
        Some("application/problem+json")
    );
}

/// Each answer that no row keeps has the type of its rule, or `unavailable` for a `503` with
/// none, its title, and `Retry-After` as the route sets it: a `429` with no time waits a day, with
/// a time that time and at least 1 second; `audit-full` with no time waits 60 seconds; the room of
/// the set waits the 60 that config gives; and `recovery-owed`, `unsettled`, `ids-taken` and
/// `stopping` carry none.
#[tokio::test]
async fn each_answer_has_its_type_and_its_wait() {
    for (answer, status, kind, rule, wait) in [
        (
            again(429, Some("over-quota"), None),
            429,
            "over-quota",
            true,
            Some("86400"),
        ),
        (
            again(429, Some("over-quota"), Some(7)),
            429,
            "over-quota",
            true,
            Some("7"),
        ),
        (
            again(429, Some("over-quota"), Some(0)),
            429,
            "over-quota",
            true,
            Some("1"),
        ),
        (
            again(503, Some("audit-full"), None),
            503,
            "audit-full",
            true,
            Some("60"),
        ),
        (
            again(503, Some("audit-full"), Some(120)),
            503,
            "audit-full",
            true,
            Some("120"),
        ),
        (
            again(503, None, Some(60)),
            503,
            "unavailable",
            false,
            Some("60"),
        ),
        (again(503, None, None), 503, "unavailable", false, None),
        (
            again(503, Some("recovery-owed"), None),
            503,
            "recovery-owed",
            true,
            None,
        ),
        (
            again(503, Some("out-of-time"), None),
            503,
            "out-of-time",
            true,
            None,
        ),
        (
            again(503, Some("ids-taken"), None),
            503,
            "ids-taken",
            true,
            None,
        ),
        (
            again(503, Some("stopping"), None),
            503,
            "stopping",
            true,
            None,
        ),
    ] {
        let (got, headers, body) = sent(answer).await;
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(got, status, "{kind}");
        assert_eq!(value["type"], format!("/problems/{kind}"), "{kind}");
        assert_eq!(value["title"], title_of(kind), "{kind}");
        // The routes send this type with this title too.
        if kind == "out-of-time" {
            let route = crate::routes::out_of_time();
            assert_eq!(value["title"], route.title);
        }
        assert_eq!(value.get("rule").is_some(), rule, "{kind}");
        assert_eq!(header(&headers, header::RETRY_AFTER), wait, "{kind}");
    }
    let named = RecordChangeAnswer::Again {
        status: 503,
        rule: Some("unsettled"),
        detail: String::from("owes"),
        retry_after: None,
        command: Some(CommandId::new("records:ab:cd").unwrap()),
    };
    let (_, headers, body) = sent(named).await;
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["command"], "records:ab:cd");
    assert_eq!(header(&headers, header::RETRY_AFTER), None);
}

/// A `500` that no row keeps has the type of its rule. A `StoreError` of a start answers by its
/// name through config: `IdsTaken` is `503` `ids-taken`, `Refused` is `500` `start-refused`,
/// because the route checks the request first, `RecoveryOwed` is `503` `recovery-owed` with the
/// detail of the next start and no `Retry-After`, and a row that does not read is `500`
/// `row-unread`.
#[tokio::test]
async fn a_store_error_of_a_start_answers_by_its_name() {
    for rule in ["row-unread", "key-collision", "start-refused", "internal"] {
        let internal = RecordChangeAnswer::Internal {
            rule,
            detail: String::from("a defect"),
        };
        let (status, _, body) = sent(internal).await;
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((status, value["rule"].as_str()), (500, Some(rule)));
    }
    for (error, status, rule, detail) in [
        (
            state::StoreError::IdsTaken { draws: 4 },
            503,
            "ids-taken",
            None,
        ),
        (
            state::StoreError::Refused {
                problem: String::from("no"),
            },
            500,
            "start-refused",
            None,
        ),
        (
            state::StoreError::RecoveryOwed {
                key: String::from("ab"),
            },
            503,
            "recovery-owed",
            Some(RECOVERY_OWED),
        ),
        (
            state::StoreError::Unreadable {
                table: "record_changes",
                id: String::from("ab"),
                problem: String::from("a body"),
            },
            500,
            "row-unread",
            None,
        ),
    ] {
        let (got, headers, body) = sent(store_answer(&error)).await;
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (got, value["type"].as_str()),
            (status, Some(&*format!("/problems/{rule}")))
        );
        assert_eq!(header(&headers, header::RETRY_AFTER), None, "{rule}");
        if let Some(detail) = detail {
            assert_eq!(value["detail"], detail);
        }
    }
}

/// `recovery-owed` has one title, which names no way out, and the detail that config gives: the
/// next start, or a later build that a restart of this build does not reach.
#[tokio::test]
async fn recovery_owed_has_a_neutral_title_and_the_detail_of_what_decides_it() {
    for detail in [RECOVERY_OWED, RECOVERY_LATER_BUILD] {
        let owed = RecordChangeAnswer::Again {
            status: 503,
            rule: Some("recovery-owed"),
            detail: String::from(detail),
            retry_after: None,
            command: None,
        };
        let (status, headers, body) = sent(owed).await;
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, 503);
        assert_eq!(
            value["title"],
            "A change with this key waits for its recovery"
        );
        assert_eq!(value["detail"], detail);
        assert_eq!(header(&headers, header::RETRY_AFTER), None);
    }
}
