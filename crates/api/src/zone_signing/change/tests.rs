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
        (
            &[JSON],
            r#"{"enabled": false, "old_ds_is_gone": "0123456789abcdef0123456789abcdef"}"#,
            400,
            None,
        ),
        (
            &[JSON],
            r#"{"enabled": true, "old_ds_is_gone": "0123456789ABCDEF0123456789ABCDEF"}"#,
            422,
            Some("unreadable-body"),
        ),
        (
            &[JSON],
            r#"{"enabled": true, "old_ds_is_gone": true}"#,
            422,
            Some("unreadable-body"),
        ),
        (
            &[JSON],
            r#"{"enabled": true, "old_ds_is_gone": null}"#,
            422,
            Some("unreadable-body"),
        ),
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
                       "retired": "keys.retired-1.toml"},
               "warnings": ["backup_needs_passphrase"]})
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

async fn caller_of(state: &ApiState, token: &str) -> auth::Caller {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let client = crate::guard::Client(None, None, false);
    let caller = auth::reader(state, &headers, client, Needs::Own, now_seconds);
    caller.await.unwrap()
}

fn own() -> config::CommandId {
    config::CommandId::new("own").unwrap()
}

/// A change whose end a restore took has a type of its own, and it never says that nothing changed.
/// Break: it is a refusal as each other one.
#[tokio::test]
async fn an_end_that_is_not_known_says_so() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let id = ZoneId::new("static-zone").unwrap();
    let caller = caller_of(&state, crate::testing::TOKEN).await;
    let sent = (&own(), SentAgain::ByKey);
    let told = refusal(&state, &caller, (&id, sent), SignOnError::NotKnown(own()));
    assert_eq!(told.status, 409, "{told:?}");
    assert!(told.kind.ends_with("/outcome-unknown"), "{told:?}");
    assert!(told.detail.contains("GET on this path"), "{told:?}");
    assert!(told.detail.contains("another Idempotency-Key"), "{told:?}");
    assert_eq!(told.old_ds_ends, None);
    for wrong in ["nothing changed", "Nothing of this request"] {
        assert!(!told.detail.contains(wrong), "{told:?}");
    }
}

/// The field with the earlier ends names the first ten and counts the rest, as the text does. It has the mark
/// for a caller who can give the answer, and for no other one.
/// Breaks: the field names every end. An account that is no admin gets the mark.
#[tokio::test]
async fn the_field_has_ten_ends_and_the_mark_for_an_admin() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let id = ZoneId::new("static-zone").unwrap();
    let caller = caller_of(&state, crate::testing::TOKEN).await;
    let mark = state::EndsMark::from_text(&"5".repeat(32)).unwrap();
    let row = |at: u8| state::OverrideRow {
        audit: [at; 16],
        command: config::CommandId::new(format!("end-{at}")).unwrap(),
        apex: b"\x06static\x04test\0".to_vec(),
        asked: match at % 2 {
            0 => state::OverrideWay::Leave,
            _ => state::OverrideWay::Delete,
        },
        actor: String::from("a person"),
        shown: String::from("the state"),
        said: String::from("the words"),
        state: state::AuditState::Applied,
        result: None,
        received_at: UnixSeconds::new(1000 + i64::from(at)),
        settled_at: None,
    };
    for (way, status, has_mark) in [
        (OldDsWay::Answer, 409, true),
        (OldDsWay::AnswerAgain, 409, true),
        (OldDsWay::AskAnAdmin, 403, false),
    ] {
        let error = SignOnError::OldDs {
            zone: id.clone(),
            apex: dns_proto::Name::from_text("static.test").unwrap(),
            ends: state::OpenEnds {
                rows: (0..12).map(row).collect(),
                mark,
            },
            way,
        };
        let told = refusal(&state, &caller, (&id, (&own(), SentAgain::ByKey)), error);
        assert_eq!(told.status, status, "{told:?}");
        assert_eq!(
            told.detail.contains(&mark.to_string()),
            has_mark,
            "{told:?}"
        );
        assert!(told.detail.contains("and 2 more"), "{told:?}");
        let field = serde_json::to_value(told.old_ds_ends).unwrap();
        assert_eq!(field.get("mark").is_some(), has_mark, "{field}");
        assert_eq!(field["ends"].as_array().unwrap().len(), 10, "{field}");
        assert_eq!(field["more"], 2, "{field}");
        let second = serde_json::json!({"action": "delete", "at": 1001, "command": "end-1"});
        assert_eq!(field["ends"][1], second, "{field}");
    }
}

/// An admin at the bound of a day gets the refusal of the change, with the time from which the next word is
/// possible. Break: it is an error of the server.
#[tokio::test]
async fn an_admin_at_the_bound_hears_when_the_next_word_is_possible() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let id = ZoneId::new("static-zone").unwrap();
    let caller = caller_of(&state, crate::testing::TOKEN).await;
    let error = SignOnError::TooMany {
        apex: dns_proto::Name::from_text("static.test").unwrap(),
        next: UnixSeconds::new(1_700_000_000),
    };
    let told = refusal(&state, &caller, (&id, (&own(), SentAgain::ByKey)), error);
    assert_eq!(
        (told.status, &*told.kind),
        (409, "/problems/signing-refused")
    );
    for part in ["static.test", "200", "2023-11-14"] {
        assert!(told.detail.contains(part), "{told:?}");
    }
}

/// A change that is recorded and not at its end says so, and never that nothing was recorded. Only one with
/// a key can be sent again for its answer. An earlier change that is open has the words of each other route.
/// Breaks: the own change has the words of an earlier one. A request with no key is told to come again.
#[tokio::test]
async fn an_own_change_that_goes_on_is_recorded() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (limited, _) = limited_with(&state, &on("static.test", Level::Modify));
    let id = ZoneId::new("static-zone").unwrap();
    for token in [crate::testing::TOKEN, &limited] {
        let caller = caller_of(&state, token).await;
        let told = |command: &str, again| {
            let command = config::CommandId::new(command).unwrap();
            let error = CommandError::NotSettled { command };
            let told = refusal(&state, &caller, (&id, (&own(), again)), error.into());
            assert_eq!(told.status, 409, "{told:?}");
            assert!(told.kind.ends_with("/not-settled"), "{told:?}");
            assert_eq!(told.title, "A change has not settled");
            told
        };
        for again in [SentAgain::ByKey, SentAgain::IsNew] {
            let told = told("own", again);
            let says = |words: &str| told.detail.contains(words) || told.title.contains(words);
            assert!(says("is recorded and goes on"), "{told:?}");
            assert!(says("GET /api/zones/static-zone/signing"), "{told:?}");
            for wrong in ["nothing was recorded", "Send it again", "earlier"] {
                assert!(!says(wrong), "{told:?}");
            }
            let has_key = again == SentAgain::ByKey;
            assert_eq!(says("same Idempotency-Key"), has_key, "{told:?}");
        }
        let other = told("another", SentAgain::ByKey);
        assert!(other.detail.contains("nothing was recorded"), "{other:?}");
    }
}

/// A change that failed can have its key in its place, so each account hears that and is sent to `GET`,
/// also one that does not hear the reason. No reason names a key file.
/// Breaks: the shared words, which say to send it again. The reason of the ledger as it is.
#[tokio::test]
async fn a_change_that_failed_can_have_its_key_in_its_place() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (limited, _) = limited_with(&state, &on("static.test", Level::Modify));
    let id = ZoneId::new("static-zone").unwrap();
    for (token, hears) in [(crate::testing::TOKEN, true), (limited.as_str(), false)] {
        let caller = caller_of(&state, token).await;
        let told = |problem: &str| {
            let error = CommandError::AlreadyFailed {
                id: own(),
                problem: String::from(problem),
            };
            let sent = (&own(), SentAgain::ByKey);
            let told = refusal(&state, &caller, (&id, sent), error.into());
            assert_eq!(told.status, 409, "{told:?}");
            assert!(told.kind.ends_with("/already-refused"), "{told:?}");
            let read = "GET /api/zones/static-zone/signing and GET /api/audit before";
            for words in ["its new key can be in its place", read] {
                assert!(told.detail.contains(words), "{told:?}");
            }
            assert!(!told.detail.contains("another Idempotency-Key"), "{told:?}");
            told.detail
        };
        assert_eq!(
            told("the journal moved").contains("the journal moved"),
            hears
        );
        let named = told("secrets/dnssec/static-zone/keys.toml does not read (why)");
        assert_eq!(named.contains(ONLY_COPY), hears, "{named}");
        assert!(
            !names_a_key_file(&named) && !named.contains("(why)"),
            "{named}"
        );
    }
}

const ONLY_COPY: &str = "Do not delete one, because it can be the only copy of a key. The log of the \
                         server has the reason and the next step";

/// The words of a reason that the ledger no longer keeps come to each account as they are, with no pointer
/// to a log that has nothing more.
/// Break: the reason that is gone comes as a reason that the account cannot read.
#[tokio::test]
async fn a_reason_that_is_gone_points_to_no_log() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (limited, _) = limited_with(&state, &on("static.test", Level::Modify));
    let id = ZoneId::new("static-zone").unwrap();
    for token in [crate::testing::TOKEN, &limited] {
        let caller = caller_of(&state, token).await;
        let error = CommandError::AlreadyFailed {
            id: own(),
            problem: String::from(state::REASON_GONE),
        };
        let sent = (&own(), SentAgain::ByKey);
        let told = refusal(&state, &caller, (&id, sent), error.into());
        assert!(told.detail.ends_with(state::REASON_GONE), "{told:?}");
        assert!(told.detail.contains("can be in its place"), "{told:?}");
        assert!(!told.detail.contains("log of the server"), "{told:?}");
    }
}

/// A zone can have the name of a key file. The refusal of its held name keeps its words and its way out.
/// Break: the look for the names of key files at a refusal that has words of its own.
#[tokio::test]
async fn an_apex_is_no_key_file() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let caller = caller_of(&state, crate::testing::TOKEN).await;
    let zone = ZoneId::new("static-zone").unwrap();
    let apex = dns_proto::Name::from_text("keys.toml.").unwrap();
    let error = SignOnError::IsHeld {
        zone: zone.clone(),
        apex,
    };
    let words = error.to_string();
    let sent = (&own(), SentAgain::ByKey);
    let told = refusal(&state, &caller, (&zone, sent), error);
    assert_eq!(told.detail, words);
    assert!(words.contains("override keys.toml."), "{words}");
}

fn names_a_key_file(text: &str) -> bool {
    ["secrets", "keys.toml", "keys.retired"]
        .iter()
        .any(|name| text.contains(name))
}

/// A key file that cannot be used, a damaged one and a store of keys that is not open have fixed words, also
/// for an operator, and the way out. The refusal for the role speaks of this request alone.
/// Break: the words of the config manager, with the path, the fault and the retired name.
#[tokio::test]
async fn a_refusal_names_no_key_file() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let caller = caller_of(&state, crate::testing::TOKEN).await;
    let id = ZoneId::new("static-zone").unwrap();
    let fault = config::command::KeyFileFault::Linked;
    let (zone, retired) = (id.clone(), String::from("keys.retired-1.toml"));
    for (error, way_out) in [
        (
            SignOnError::KeyRefused {
                zone: id.clone(),
                fault,
            },
            "Stop the server",
        ),
        (
            SignOnError::KeyDamaged {
                zone,
                fault,
                retired,
            },
            "`new_key` makes another key",
        ),
        (SignOnError::NoKeyFiles(fault), "The log of the server"),
    ] {
        let told = refusal(&state, &caller, (&id, (&own(), SentAgain::ByKey)), error);
        assert_eq!(told.status, 409, "{told:?}");
        assert!(told.detail.contains(way_out), "{told:?}");
        assert!(!names_a_key_file(&told.detail), "{told:?}");
        assert!(!told.detail.contains(&fault.to_string()), "{told:?}");
    }
    let role = SignOnError::NeedsAdmin(id.clone());
    let told = refusal(&state, &caller, (&id, (&own(), SentAgain::ByKey)), role);
    assert_eq!(told.status, 403);
    assert!(
        told.detail.ends_with("Nothing of this request changed"),
        "{told:?}"
    );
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
        let caller = caller_of(&state, token).await;
        let failed = state::StoreError::Failed {
            operation: "reading a command",
            problem: String::from("the words of the disk"),
        };
        let told = refusal(
            &state,
            &caller,
            (&id, (&own(), SentAgain::ByKey)),
            CommandError::Storage(failed).into(),
        );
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
