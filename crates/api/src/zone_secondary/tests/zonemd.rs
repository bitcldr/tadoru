//! `zonemd` and `verification` of a secondary in `GET /api/zones/{id}`: the value that its
//! `zone.toml` writes, and the last ZONEMD verification of a copy, which the report of the refresh
//! task holds. Each test reads the answer of the route by literal.

use super::*;
use tadoru_core::Revision;
use zone::copy::{CopyVerification, VerificationOutcome};
use zone::zonemd::{HashAlgorithm, Scheme, ZonemdFailure};

/// The `zone.toml` of `copy.test` with one primary and `zonemd = word`.
fn meta_with(word: &str) -> String {
    format!("{PLAIN_META}zonemd = \"{word}\"\n")
}

/// A verification at `at` of the copy at serial 5, with `outcome` and `pair`.
fn verified(at: u64, outcome: VerificationOutcome, pair: Option<(u8, u8)>) -> CopyVerification {
    CopyVerification {
        at: whole(at),
        serial: dns_proto::Serial::new(5),
        outcome,
        pair,
        dnssec: false,
        detail: String::from("the SHA-384 digest of 4 records matches"),
    }
}

/// The report of `copy-test` after a load at `at`, with `verification`.
fn report_with(at: u64, verification: Option<CopyVerification>) -> CopyTries {
    let mut tried = fresh_try(at);
    tried.verification = verification;
    report_of(&copy_id(), tried)
}

/// Each field of `verification` by literal, beside `zonemd` `null` for a zone that takes the value
/// of `[zones]`: the time, the serial, the outcome, the scheme and the algorithm of the record that
/// decided, in that order, `dnssec` and the words. No `reason` for a copy that verified. Break: the
/// scheme and the algorithm swapped in the row.
#[tokio::test]
async fn each_field_of_a_verification_is_named_by_literal() {
    let served = served();
    served.load(5, "");
    let at = now_seconds();
    let verification = verified(at, VerificationOutcome::Verified, Some((1, 2)));
    served.report(report_with(at, Some(verification)));
    let row = served.one().await;
    let secondary = row["secondary"].as_object().unwrap();
    assert_eq!(secondary.get("zonemd"), Some(&Value::Null), "{row}");
    assert_eq!(
        secondary["verification"],
        json!({
            "at": at,
            "serial": 5,
            "outcome": "verified",
            "scheme": 1,
            "algorithm": 2,
            "dnssec": false,
            "detail": "the SHA-384 digest of 4 records matches",
        }),
        "{row}"
    );
}

/// Each outcome of a copy that loaded is named by its word, with no `reason`, and a copy with no
/// record that decided has no `scheme` and no `algorithm`. Break: `absent` and `unsupported` swapped
/// in the map of the outcome.
#[tokio::test]
async fn each_outcome_of_a_copy_that_loaded_is_named_by_literal() {
    let served = served();
    let at = now_seconds();
    for (outcome, word) in [
        (VerificationOutcome::Verified, "verified"),
        (VerificationOutcome::Absent, "absent"),
        (VerificationOutcome::Unsupported, "unsupported"),
    ] {
        served.report(report_with(at, Some(verified(at, outcome, None))));
        let row = served.one().await;
        let verification = row["secondary"]["verification"].as_object().unwrap();
        assert_eq!(verification["outcome"], word, "{row}");
        for key in ["reason", "scheme", "algorithm"] {
            assert!(verification.get(key).is_none(), "{word}: {key}: {row}");
        }
    }
}

/// The failure after `failure` in the order of the table of the reasons of a refusal, the first
/// for `None`, and `None` after the last. The match names every variant of `ZonemdFailure` with
/// no `_` arm, so a new variant does not compile until it takes its place in this order, and
/// [`each_word_of_a_refusal_is_its_reason`] then holds its word.
fn failure_after(failure: Option<&ZonemdFailure>) -> Option<ZonemdFailure> {
    match failure {
        None => Some(ZonemdFailure::Digest {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        }),
        Some(ZonemdFailure::Digest { .. }) => Some(ZonemdFailure::Serial {
            zonemd: dns_proto::Serial::new(4),
            soa: dns_proto::Serial::new(5),
        }),
        Some(ZonemdFailure::Serial { .. }) => Some(ZonemdFailure::Length {
            algorithm: HashAlgorithm::Sha512,
            octets: 12,
        }),
        Some(ZonemdFailure::Length { .. }) => Some(ZonemdFailure::Twice {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        }),
        Some(ZonemdFailure::Twice { .. }) => Some(ZonemdFailure::Malformed { octets: 5 }),
        Some(ZonemdFailure::Malformed { .. }) => Some(ZonemdFailure::NoSoa { count: 0 }),
        Some(ZonemdFailure::NoSoa { .. }) => None,
    }
}

/// Each word of the table of the reasons of a refusal reaches `verification.reason` with the
/// outcome `refused`. The words of a secondary come from the code that gives them: one failure of
/// each variant of `ZonemdFailure`, from [`failure_after`], whose match has no `_` arm, and the
/// words of a copy that must verify. The words of the DNSSEC part, which only a local root meets,
/// come by literal. Break: `digest` and `serial` swapped in the words of a reason.
#[tokio::test]
async fn each_word_of_a_refusal_is_its_reason() {
    let failures: Vec<ZonemdFailure> =
        std::iter::successors(failure_after(None), |failure| failure_after(Some(failure)))
            .collect();
    let mut words: Vec<&'static str> = vec![
        zone::zonemd::REASON_ABSENT,
        zone::zonemd::REASON_UNSUPPORTED,
    ];
    words.extend(failures.iter().map(ZonemdFailure::reason));
    words.extend([
        "keys",
        "signature",
        "missing",
        "unproved",
        "clock",
        "budget",
    ]);
    assert_eq!(
        words,
        [
            "absent",
            "unsupported",
            "digest",
            "serial",
            "length",
            "twice",
            "malformed",
            "soa",
            "keys",
            "signature",
            "missing",
            "unproved",
            "clock",
            "budget"
        ],
        "the table of the reasons of a refusal"
    );
    let served = served();
    let at = now_seconds();
    for word in words {
        let refused = VerificationOutcome::Refused { reason: word };
        served.report(report_with(at, Some(verified(at, refused, Some((1, 1))))));
        let row = served.one().await;
        let verification = &row["secondary"]["verification"];
        assert_eq!(verification["outcome"], "refused", "{word}: {row}");
        assert_eq!(verification["reason"], word, "{row}");
        assert_eq!(verification["scheme"], 1, "{row}");
    }
}

/// A zone that never verified a copy has no `verification`, not even `null`: with no report, with
/// a report that holds only another zone with a verification, and with a try of the zone and no
/// verification yet. The control: the same try with a verification shows it. Break: `verification` written as `null`
/// where there is none.
#[tokio::test]
async fn a_zone_that_never_verified_has_no_verification() {
    let served = served();
    let at = now_seconds();
    let absent = |row: &Value| {
        let secondary = row["secondary"].as_object().unwrap();
        assert!(!secondary.contains_key("verification"), "{row}");
        assert!(secondary.contains_key("zonemd"), "{row}");
    };
    absent(&served.one().await);
    let mut other = fresh_try(at);
    other.verification = Some(verified(at, VerificationOutcome::Verified, Some((1, 1))));
    served.report(report_of(&zone::ZoneId::new("other-test").unwrap(), other));
    absent(&served.one().await);
    served.report(report_with(at, None));
    absent(&served.one().await);
    served.load(5, "");
    absent(&served.one().await);
    let verification = verified(at, VerificationOutcome::Absent, None);
    served.report(report_with(at, Some(verification)));
    let row = served.one().await;
    assert_eq!(
        row["secondary"]["verification"]["outcome"], "absent",
        "{row}"
    );
}

/// `zonemd` is the word of `zone.toml`, and a value of `off` there hides a verification that the
/// report still holds, as for a moment after a revision to `off`. So does `off` in force from
/// `zones.zonemd` of `server.toml`, set through `PATCH /api/server`, for a zone whose `zone.toml`
/// names none. The control: under `verify` and `require` the same report shows it. Break: the
/// filter of the value in force dropped, or the filter read from `zone.toml` alone.
#[tokio::test]
async fn off_hides_a_verification_that_the_report_holds() {
    let at = now_seconds();
    for (word, shown) in [("off", false), ("verify", true), ("require", true)] {
        let served = served_with(Role::Viewer, &[("copy-test", &meta_with(word))]);
        let verification = verified(at, VerificationOutcome::Verified, Some((1, 1)));
        served.report(report_with(at, Some(verification)));
        let row = served.one().await;
        let secondary = row["secondary"].as_object().unwrap();
        assert_eq!(secondary["zonemd"], word, "{row}");
        assert_eq!(
            secondary.contains_key("verification"),
            shown,
            "{word}: {row}"
        );
    }
    let served = served_with(Role::Operator, &[("copy-test", PLAIN_META)]);
    let verification = verified(at, VerificationOutcome::Verified, Some((1, 1)));
    served.report(report_with(at, Some(verification)));
    assert!(
        served.one().await["secondary"]
            .get("verification")
            .is_some(),
        "the control under the default of [zones]"
    );
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from(r#"{"zones.zonemd": "off"}"#))
        .unwrap();
    let (status, _, body) = call(&served.router(), request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = served.one().await;
    let secondary = row["secondary"].as_object().unwrap();
    assert_eq!(secondary.get("zonemd"), Some(&Value::Null), "{row}");
    assert!(!secondary.contains_key("verification"), "{row}");
}

/// Where the `zone.toml` of the revision does not read, the read has no `zonemd`, not `null`: the
/// zone may write a value, so `null` would say what the read does not know. The verification of the
/// report still shows. Break: `null` written where the file does not read.
#[cfg(debug_assertions)]
#[tokio::test]
async fn zonemd_is_absent_where_the_file_does_not_read() {
    let served = served_with(Role::Viewer, &[("copy-test", &meta_with("require"))]);
    served.load(5, "");
    let at = now_seconds();
    let verification = verified(at, VerificationOutcome::Verified, Some((1, 1)));
    served.report(report_with(at, Some(verification)));
    let view = served.manager.zones().zone_view().unwrap();
    let mut snapshot = (*view.snapshot).clone();
    // A revision that the store holds no record of, so the file of the zone does not read.
    snapshot.revision = Revision::new(9_999);
    config::publish_view_for_tests(
        &served.manager,
        config::command::view::ZoneView::for_tests(
            Arc::new(snapshot),
            Ok(view.zones().unwrap().clone()),
            Some(&view),
        ),
    );
    let row = served.one().await;
    let secondary = row["secondary"].as_object().unwrap();
    assert!(!secondary.contains_key("bounds"), "{row}");
    assert!(!secondary.contains_key("zonemd"), "{row}");
    assert_eq!(secondary["verification"]["outcome"], "verified", "{row}");
}

/// The new schemas name their words and their required fields by literal, and `zonemd` of a
/// secondary is optional and nullable. Break: the word of a reason renamed in the schema.
#[test]
fn the_schemas_of_zonemd_are_named_by_literal() {
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    for (schema, values) in [
        ("ZonemdPolicy", json!(["off", "verify", "require"])),
        (
            "ZonemdVerificationOutcome",
            json!(["verified", "absent", "unsupported", "refused"]),
        ),
        (
            "ZonemdReason",
            json!([
                "absent",
                "unsupported",
                "digest",
                "serial",
                "length",
                "twice",
                "malformed",
                "soa",
                "keys",
                "signature",
                "missing",
                "unproved",
                "clock",
                "budget",
                "parent-unknown"
            ]),
        ),
    ] {
        assert_eq!(schemas[schema]["enum"], values, "{schema}");
    }
    assert_eq!(
        schemas["ZonemdVerificationRow"]["required"],
        json!(["at", "serial", "outcome", "dnssec", "detail"]),
    );
    let zonemd = &schemas["SecondaryRow"]["properties"]["zonemd"];
    assert_eq!(
        zonemd["oneOf"][0]["$ref"], "#/components/schemas/ZonemdPolicy",
        "{zonemd}"
    );
    assert_eq!(zonemd["oneOf"][1]["type"], "null", "{zonemd}");
    for reason in super::super::ZonemdReason::ALL {
        assert_eq!(
            serde_json::to_value(reason).unwrap(),
            reason.as_str(),
            "{reason:?}"
        );
    }
}
