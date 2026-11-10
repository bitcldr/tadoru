//! The tests of the problems of a refused list. Each document is a literal written by hand.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::{StatusCode, header};
use blocklist::gate::Refusal;
use blocklist::{Action, Checksum};
use serde_json::json;

use super::*;
use crate::list_upload::check::Sorted;

/// Counts with a different number in every field, so a field that moves to another one shows,
/// and the numbers of the sort where `sorted` says.
fn counts(sorted: bool) -> Counted {
    let unread = blocklist::UnreadCounts {
        modifier: 1,
        regex: 2,
        wildcard: 3,
        leading_dot: 4,
        cosmetic: 5,
        url: 6,
        other: 7,
    };
    Counted {
        lines: 11,
        candidates: 14,
        ignored: 15,
        unsupported: 16,
        invalid: 17,
        unread,
        sorted: sorted.then_some(Sorted {
            rules: 12,
            duplicates: 13,
            cancelled: 18,
            cancels_unmatched: 19,
        }),
    }
}

/// `counts(sorted)` as the answer writes it.
fn counts_json(sorted: bool) -> serde_json::Value {
    let mut counts = json!({
        "lines": 11,
        "candidates": 14,
        "ignored": 15,
        "unsupported": 16,
        "invalid": 17,
        "unread": {
            "modifier": 1,
            "regex": 2,
            "wildcard": 3,
            "leading_dot": 4,
            "cosmetic": 5,
            "url": 6,
            "other": 7,
        },
    });
    if sorted {
        counts["duplicates"] = json!(13);
        counts["cancelled"] = json!(18);
        counts["cancels_unmatched"] = json!(19);
    }
    counts
}

/// A checksum of 32 bytes of `0xab`.
fn checksum() -> Checksum {
    Checksum::new([0xab; 32])
}

/// The status, the content type and the body of the answer to `why`.
async fn answered(
    why: Refusal,
    counts: Option<Counted>,
) -> (StatusCode, String, serde_json::Value) {
    let checksum = counts.map(|_| checksum());
    let refused = Refused {
        why,
        counts,
        checksum,
    };
    let response = ListProblem::of(&refused).into_response();
    let status = response.status();
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, kind, serde_json::from_slice(&bytes).unwrap())
}

/// The members of `list-unusable` that every gate has, with `gate` and the members of that gate.
fn unusable(detail: &str, gate: &str, members: serde_json::Value) -> serde_json::Value {
    let mut document = json!({
        "type": "/problems/list-unusable",
        "title": "That list is not one this server can use",
        "status": 422,
        "detail": detail,
        "gate": gate,
    });
    for (key, value) in members.as_object().unwrap() {
        document[key] = value.clone();
    }
    document
}

/// Each gate that refuses a list as unusable answers `422 list-unusable`, with its numbers, the
/// counts, the words of the record, and no member of another gate.
#[tokio::test]
async fn each_unusable_list_answers_422_with_the_numbers_of_its_gate() {
    let cases = [
        (
            Refusal::TooLarge {
                bytes: 2049,
                limit: 2048,
            },
            None,
            unusable(
                "its body is 2049 bytes decoded, and one source holds 2048",
                "too_large",
                json!({"bytes": 2049, "limit": 2048}),
            ),
        ),
        (
            Refusal::NotAList {
                invalid: 21,
                candidates: 101,
                limit: 20,
            },
            Some(counts(false)),
            unusable(
                "21 of its 101 rule lines are not names, and a list is allowed 20 percent",
                "not_a_list",
                json!({"invalid": 21, "candidates": 101, "limit": 20, "counts": counts_json(false)}),
            ),
        ),
        (
            Refusal::TooFew {
                rules: 0,
                floor: 1,
                action: Action::Block,
            },
            Some(counts(true)),
            unusable(
                "it holds 0 block rules, and the fewest this source is allowed is 1",
                "too_few",
                json!({"rules": 0, "floor": 1, "counts": counts_json(true)}),
            ),
        ),
        (
            Refusal::TooBig {
                bytes: 2000,
                limit: 1024,
            },
            Some(counts(true)),
            unusable(
                "it compiles to 2000 bytes, and one set is allowed 1024",
                "too_big",
                json!({"bytes": 2000, "limit": 1024, "counts": counts_json(true)}),
            ),
        ),
        (
            Refusal::Drifted {
                declared: 1000,
                rules: 940,
                short: 6,
                limit: 5,
            },
            Some(counts(true)),
            unusable(
                "the publisher declares 1000 entries and this read 940 rules, which is 6 percent \
                 short, and 5 percent is allowed",
                "drifted",
                json!({
                    "declared": 1000,
                    "read": 940,
                    "short": 6,
                    "limit": 5,
                    "counts": counts_json(true),
                }),
            ),
        ),
    ];
    for (why, counts, document) in cases {
        let (status, kind, body) = answered(why, counts).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(kind, "application/problem+json");
        assert_eq!(body, document);
    }
}

/// The continuity gate answers `409 list-shrinks`, with every number of the gate, the checksum of
/// the list and the counts.
#[tokio::test]
async fn a_smaller_list_answers_409_with_its_checksum() {
    let why = Refusal::Shrank {
        rules: 120,
        before: 200,
        retained: 99,
        kept: 49,
        share: 50,
    };
    let (status, kind, body) = answered(why, Some(counts(true))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(kind, "application/problem+json");
    assert_eq!(
        body,
        json!({
            "type": "/problems/list-shrinks",
            "title": "That list is much smaller than the one it replaces",
            "status": 409,
            "detail": "it holds 99 of the 200 rules it had, which is 49 percent, and the least \
                       this source may keep is 50 percent",
            "rules": 120,
            "before": 200,
            "retained": 99,
            "kept": 49,
            "share": 50,
            "checksum": "abababababababababababababababababababababababababababababababab",
            "counts": counts_json(true),
        })
    );
}

/// A refusal that the check cannot make answers 500 and does not panic: a body that stopped at
/// the limit, an accepted body, and a shrink with no checksum.
#[tokio::test]
async fn a_refusal_the_check_cannot_make_answers_500() {
    let cases = [
        (
            Refusal::TooLargeToRead { read: 10, limit: 9 },
            Some(counts(true)),
        ),
        (
            Refusal::Changed {
                asked: checksum(),
                arrived: Checksum::new([0; 32]),
            },
            Some(counts(true)),
        ),
        (
            Refusal::Shrank {
                rules: 1,
                before: 2,
                retained: 1,
                kept: 50,
                share: 60,
            },
            None,
        ),
    ];
    for (why, counts) in cases {
        let (status, _, body) = answered(why, counts).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["type"], "/problems/internal");
    }
    // A shrink with its counts and no checksum: the accept needs the checksum, so it is no shrink
    // this can answer.
    let unchecked = Refused {
        why: Refusal::Shrank {
            rules: 1,
            before: 2,
            retained: 1,
            kept: 50,
            share: 60,
        },
        counts: Some(counts(true)),
        checksum: None,
    };
    let response = ListProblem::of(&unchecked).into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// The detail of each answer is the words of the record, which a keyed refusal keeps.
#[test]
fn the_detail_is_the_words_of_the_record() {
    let why = Refusal::TooFew {
        rules: 0,
        floor: 1,
        action: Action::Allow,
    };
    let refused = Refused {
        why: why.clone(),
        counts: Some(counts(true)),
        checksum: Some(checksum()),
    };
    assert_eq!(
        ListProblem::of(&refused).detail(),
        "it holds 0 allow rules, and the fewest this source is allowed is 1"
    );
    assert_eq!(ListProblem::of(&refused).detail(), why.to_string());
}

/// `detail()`, which the record of a keyed refusal keeps, is the `detail` of the answer itself,
/// for a shrink and for a refusal the check cannot make.
#[tokio::test]
async fn the_detail_of_the_record_is_the_detail_of_the_answer() {
    let cases = [
        Refusal::Shrank {
            rules: 120,
            before: 200,
            retained: 99,
            kept: 49,
            share: 50,
        },
        Refusal::TooLargeToRead { read: 10, limit: 9 },
    ];
    for why in cases {
        let refused = Refused {
            why,
            counts: Some(counts(true)),
            checksum: Some(checksum()),
        };
        let problem = ListProblem::of(&refused);
        let kept = String::from(problem.detail());
        let response = problem.into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["detail"], kept, "{body}");
    }
}

/// The schema of each problem names its required members, and no optional member takes `null`.
#[test]
fn each_schema_names_its_required_members_and_no_null() {
    let schema = |of: utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>| {
        serde_json::to_value(of).unwrap()
    };
    let unusable = schema(<ListUnusable as utoipa::PartialSchema>::schema());
    let mut required: Vec<&str> = unusable["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(required, ["detail", "gate", "status", "title", "type"]);
    for member in [
        "bytes",
        "limit",
        "invalid",
        "candidates",
        "rules",
        "floor",
        "declared",
        "read",
        "short",
    ] {
        let kind = &unusable["properties"][member]["type"];
        assert_eq!(kind, "integer", "{member}: {unusable}");
    }
    assert_eq!(
        unusable["properties"]["counts"]["$ref"], "#/components/schemas/ListCounts",
        "{unusable}"
    );

    let shrinks = schema(<ListShrinks as utoipa::PartialSchema>::schema());
    let mut required: Vec<&str> = shrinks["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(
        required,
        [
            "before", "checksum", "counts", "detail", "kept", "retained", "rules", "share",
            "status", "title", "type",
        ]
    );

    assert_eq!(
        shrinks["properties"]["counts"]["$ref"],
        "#/components/schemas/ListCounts"
    );

    let counts = schema(<ListCounts as utoipa::PartialSchema>::schema());
    let mut required: Vec<&str> = counts["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(
        required,
        [
            "candidates",
            "ignored",
            "invalid",
            "lines",
            "unread",
            "unsupported"
        ]
    );
    for member in ["duplicates", "cancelled", "cancels_unmatched"] {
        assert_eq!(
            counts["properties"][member]["type"], "integer",
            "{member}: {counts}"
        );
    }

    let gate = schema(<UnusableGate as utoipa::PartialSchema>::schema());
    assert_eq!(
        gate["enum"],
        json!(["too_large", "not_a_list", "too_few", "too_big", "drifted"])
    );
}

/// The report of a source and a refused list build their counts from the same reader counts, each
/// field into its own member.
#[test]
fn the_counts_of_a_report_keep_each_field() {
    let counted = counts(true);
    let sorted = counted.sorted.unwrap();
    let read = blocklist::Counts {
        lines: counted.lines,
        rules: sorted.rules,
        duplicates: sorted.duplicates,
        candidates: counted.candidates,
        ignored: counted.ignored,
        unsupported: counted.unsupported,
        invalid: counted.invalid,
        unread: counted.unread,
        cancelled: sorted.cancelled,
        cancels_unmatched: sorted.cancels_unmatched,
    };
    let report = serde_json::to_value(crate::routes::SourceCounts::of(&read)).unwrap();
    assert_eq!(report, counts_json(true));
}
