use axum::http::Method;
use serde_json::json;
use tadoru_core::Role;

use super::*;
use crate::guard::zone_tests::{limited_with, on, send};
use crate::zones::tests::{call, four_zones_state};

const STATIC: &str = "/api/zones/static-zone/signing";
const ON: &str = r#"{"enabled": true}"#;
const JSON: (&str, &str) = ("content-type", "application/json");

/// No credential turns nothing on, and a wrong one neither.
/// Break: the handler takes a caller with no credential.
#[tokio::test]
async fn a_change_with_no_credential_is_refused() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let bare = axum::http::Request::builder()
        .method(Method::PUT)
        .uri(STATIC)
        .header(JSON.0, JSON.1)
        .body(axum::body::Body::from(ON))
        .unwrap();
    let (status, _, body) = call(&router, bare).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("static.test"), "{body}");
    let (status, _, _) = send(&router, "no-token", (&Method::PUT, STATIC), &[JSON], ON).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A zone that the account cannot view answers as one that is not there, but for the id, and for each body.
/// A right on one zone does not change its settings, so it is refused too.
/// Breaks: the body is judged before the right. The right on any zone is enough.
#[tokio::test]
async fn a_change_says_nothing_of_a_hidden_zone() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (token, _) = limited_with(&state, &on("static.test", Level::Modify));
    let whole = state::Grants::new([(tadoru_core::rights::Section::Zones, Level::Modify)], []);
    let (section, _) = limited_with(&state, &whole.unwrap());
    let router = crate::testing::router(state, crate::Door::Api);
    let ask = async |id: &str, body: &str| {
        let path = format!("/api/zones/{id}/signing");
        let (status, _, body) = send(&router, &token, (&Method::PUT, &path), &[JSON], body).await;
        (status, body.replace(id, "ID"))
    };
    for body in [
        ON,
        r#"{"enabled": false}"#,
        r#"{"enabled": true, "new_key": true}"#,
        "{",
    ] {
        let hidden = ask("dynamic-zone", body).await;
        assert_eq!(hidden.0, StatusCode::NOT_FOUND, "{body}: {hidden:?}");
        assert_eq!(hidden, ask("no-such-zone", body).await, "{body}");
    }
    let own = ask("static-zone", ON).await;
    assert_eq!(own.0, StatusCode::FORBIDDEN, "{own:?}");
    // An operator and a right on the section get to the zone, which this build does not sign.
    for allowed in [crate::testing::TOKEN, &section] {
        let (status, _, body) = send(&router, allowed, (&Method::PUT, STATIC), &[JSON], ON).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }
}

/// A request that does not read is refused, and nothing of it is taken for another one.
/// Breaks: a field that is not known is left out of the read. `If-Match` is not looked at.
#[tokio::test]
async fn a_request_that_does_not_read_is_refused() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let token = crate::testing::TOKEN;
    let router = crate::testing::router(state, crate::Door::Api);
    let tag = [JSON, ("if-match", "\"7\"")];
    for (headers, body, status, kind) in [
        (&[JSON][..], "{", 400, None),
        (&[JSON], r#"{"enabled": false, "new_key": true}"#, 400, None),
        (&tag, ON, 400, None),
        (&[], ON, 415, None),
        (&[JSON], "{}", 422, Some("unreadable-body")),
        (
            &[JSON],
            r#"{"enabled": true, "newkey": true}"#,
            422,
            Some("unreadable-body"),
        ),
        (
            &[JSON],
            r#"{"enabled": true, "algorithm": "rsasha1"}"#,
            422,
            Some("unreadable-body"),
        ),
        (
            &[JSON],
            r#"{"enabled": true, "signature_days": "40"}"#,
            422,
            Some("unreadable-body"),
        ),
        (
            &[JSON],
            r#"{"enabled": false}"#,
            409,
            Some("signing-refused"),
        ),
    ] {
        let (got, _, answer) = send(&router, token, (&Method::PUT, STATIC), headers, body).await;
        assert_eq!(got.as_u16(), status, "{body}: {answer}");
        if let Some(kind) = kind {
            assert!(
                answer.contains(&format!("/problems/{kind}")),
                "{body}: {answer}"
            );
        }
    }
}

/// This build signs no zone, so it refuses each caller, says so, and makes no key.
/// Break: the words are the ones of a zone that cannot be signed.
#[tokio::test]
async fn a_closed_build_says_that_it_cannot_sign() {
    let (_dir, state, manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    let before = manager.generations().current().unwrap();
    let token = crate::testing::TOKEN;
    for body in [ON, r#"{"enabled": true, "new_key": true, "denial": null}"#] {
        let (status, _, answer) = send(&router, token, (&Method::PUT, STATIC), &[JSON], body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert!(answer.contains("/problems/signing-refused"), "{answer}");
        assert!(answer.contains("cannot sign zones yet"), "{answer}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
    assert!(!manager.roots().state.path.join("secrets").exists());
}

/// A setting that is absent stays, `null` gives the default, and a value is the value.
/// Break: `null` reads as absent.
#[test]
fn absent_and_null_are_two_things() {
    let read = |body| serde_json::from_value::<SigningAsked>(body).unwrap();
    let on = |body| read(body).on(ZoneId::new("a-test").unwrap(), false);
    let none = on(json!({"enabled": true}));
    assert_eq!(none.algorithm, SignChoice::Keep);
    assert_eq!(none.signature_days, SignChoice::Keep);
    let null = on(json!({"enabled": true, "algorithm": null, "denial": null}));
    assert_eq!(null.algorithm, SignChoice::Default);
    assert_eq!(null.denial, SignChoice::Default);
    let set = on(
        json!({"enabled": true, "algorithm": "ed25519", "denial": "nsec3",
                        "signature_days": 40}),
    );
    assert_eq!(set.algorithm, SignChoice::Is(PolicyAlgorithm::Ed25519));
    assert_eq!(set.denial, SignChoice::Is(Denial::Nsec3));
    assert_eq!(set.signature_days, SignChoice::Is(40));
}

/// The problem of each outcome starts with what did not happen, and a new key that did not come is not said
/// to be one that was in its place.
/// Break: the outcome that is not known has the words of a key in its place.
#[test]
fn a_problem_starts_with_what_did_not_happen() {
    let of = |key, problem: Option<&str>| {
        let done = TurnedOn {
            revision: None,
            key,
            problem: problem.map(String::from),
        };
        SigningTurnedOn::of(done, |why| why.to_owned())
    };
    let made = || KeyOutcome::Made {
        tag: 7,
        algorithm: dns_proto::Algorithm::ED25519,
        retired: Some(String::from("keys.retired-1.toml")),
    };
    let done = serde_json::to_value(of(made(), None)).unwrap();
    assert_eq!(
        done,
        json!({"key": {"outcome": "made", "tag": 7, "algorithm": "ed25519",
                       "retired": "keys.retired-1.toml"}})
    );
    for (key, outcome, lead) in [
        (made(), "made", "not all of the change came: why"),
        (
            KeyOutcome::InPlaceBefore,
            "in_place_before",
            "not all of the change came: why",
        ),
        (
            KeyOutcome::NotInPlace,
            "not_in_place",
            "the new key did not come into its place: why",
        ),
        (
            KeyOutcome::NotKnown,
            "not_known",
            "it is not known if the new key came into its place: why",
        ),
    ] {
        let done = of(key, Some("why"));
        let word = done.key.outcome.word();
        let done = serde_json::to_value(done).unwrap();
        assert_eq!(done["key"]["outcome"], outcome);
        assert_eq!(word, outcome);
        assert_eq!(done["problem"], lead);
    }
    for key in [KeyOutcome::NotInPlace, KeyOutcome::NotKnown] {
        assert!(of(key, None).problem.is_some());
    }
}

/// A store that fails can do so after the key came, so its answer does not say that nothing came. The words
/// of the store stay with those who can view each part.
/// Break: the words of a change that was not recorded.
#[tokio::test]
async fn a_store_that_fails_says_that_the_change_is_not_known() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (limited, _) = limited_with(&state, &on("static.test", Level::Modify));
    let id = ZoneId::new("static-zone").unwrap();
    for (token, hears) in [(crate::testing::TOKEN, true), (limited.as_str(), false)] {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let client = crate::guard::Client(None, None);
        let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds);
        let caller = caller.await.unwrap();
        let failed = state::StoreError::Failed {
            operation: "reading a command",
            problem: String::from("the words of the disk"),
        };
        let told = refusal(&state, &caller, &id, CommandError::Storage(failed).into());
        assert_eq!(told.status, 500, "{told:?}");
        assert!(
            told.detail
                .starts_with("it is not known if the change came"),
            "{told:?}"
        );
        assert_eq!(
            told.detail.contains("the words of the disk"),
            hears,
            "{told:?}"
        );
    }
}
