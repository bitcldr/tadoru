//! A replace of the identity that the caller saw: the `pin` of the body, each refusal of it, and
//! the answer where another identity is in force. The compare is the store's, under its lock.

use super::*;

/// A pin that reads: 32 octets of 7.
fn pin_text() -> String {
    KeyPin::new([7; 32]).to_string()
}

/// The words of the refusal of a `pin` of a wrong shape.
const PIN_WORDS: &str = "`pin` is the pin that you saw, 44 characters of base64 as \
                         `public_key_sha256` of `GET` shows it, or null where you saw no identity \
                         that reads. This answer repeats no part of the body";

/// A `pin` beside `"replace": true` reaches the door as the pin that the caller saw, and `null` as
/// no identity that reads, in either order of the members. A body with no `pin` asks for a replace
/// of whatever is in force. The audit line says `replace=true` for each. Breaks: drop the `pin` of
/// the body; read `null` as no member.
#[test]
fn the_pin_of_the_body_reaches_the_door() {
    captured(|kept| async move {
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        let pin = pin_text();
        let seen = IdentityAsk::ReplaceSeen(Some(KeyPin::new([7; 32])));
        for (body, ask) in [
            (format!("{{\"replace\": true, \"pin\": \"{pin}\"}}"), seen),
            (format!("{{\"pin\": \"{pin}\", \"replace\": true}}"), seen),
            (
                String::from("{\"replace\": true, \"pin\": null}"),
                IdentityAsk::ReplaceSeen(None),
            ),
            (String::from("{\"replace\": true}"), IdentityAsk::Replace),
        ] {
            let before = audits(&kept.text()).len();
            let answer = call(&router, post(&body)).await;
            assert_eq!(answer.status, StatusCode::CREATED, "{body}: {answer:?}");
            assert_eq!(maker.asked().last().unwrap().0, ask, "{body}");
            assert!(freed(&control).await);
            let text = kept.text();
            let lines = audits(&text);
            assert_eq!(lines.len(), before + 1, "{body}");
            assert!(lines[before].contains("replace=true"), "{}", lines[before]);
        }
    });
}

/// A `pin` that is not a pin or `null` is 422 with the fixed words of the `pin`, and a `pin` with
/// no `"replace": true`, a `pin` named twice and a third member are 422 with the words of the body.
/// No answer and no line of the log repeats a part of the body, and no make reaches the door.
/// Breaks: ask the store for a replace of anything where the `pin` does not read; take a `pin`
/// beside `"replace": false`, or alone.
#[test]
fn a_pin_that_does_not_read_is_refused_with_fixed_words() {
    let text = captured(|_kept| async move {
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, _control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        let pin = pin_text();
        // The last character before the padding holds two bits under the last octet, which are 0.
        let loose = format!("{}d=", &pin[..42]);
        assert_ne!(loose, pin);
        let long = format!("{pin}\n");
        let values = [
            serde_json::json!(""),
            serde_json::json!("none"),
            serde_json::json!("tadoru-sentinel-p"),
            serde_json::json!(format!("tadoru-sentinel-p{}", "A".repeat(27))),
            serde_json::json!(loose),
            serde_json::json!(long),
            serde_json::json!("07".repeat(32)),
            serde_json::json!(7),
            serde_json::json!(false),
            serde_json::json!([pin]),
            serde_json::json!({"tadoru-sentinel-m": pin}),
        ];
        let mut cases: Vec<(String, &str)> = values
            .iter()
            .map(|value| {
                let body = serde_json::json!({"replace": true, "pin": value});
                (body.to_string(), PIN_WORDS)
            })
            .collect();
        cases.extend(
            [
                format!("{{\"pin\": \"{pin}\"}}"),
                String::from("{\"pin\": null}"),
                format!("{{\"replace\": false, \"pin\": \"{pin}\"}}"),
                String::from("{\"replace\": false, \"pin\": null}"),
                format!("{{\"replace\": null, \"pin\": \"{pin}\"}}"),
                format!("{{\"replace\": true, \"pin\": null, \"pin\": \"{pin}\"}}"),
                format!("{{\"replace\": true, \"p\\u0069n\": null, \"pin\": \"{pin}\"}}"),
                format!("{{\"replace\": true, \"pin\": \"{pin}\", \"tadoru-sentinel-k\": 1}}"),
            ]
            .map(|body| (body, BODY_WORDS)),
        );
        for (body, words) in cases {
            let answer = call(&router, post(&body)).await;
            assert_eq!(
                answer.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {answer:?}"
            );
            assert_eq!(answer.kind(), "/problems/unreadable-body", "{body}");
            assert_eq!(answer.detail(), words, "{body}");
            assert!(!answer.body.contains("sentinel"), "{body}: {answer:?}");
        }
        assert_eq!(maker.entered(), 0, "no refused body reached the door");
    });
    assert!(!text.contains("sentinel"), "{text}");
}

/// Where another identity is in force, the answer is 409 `transfer-identity-moved`: it names the
/// pin in force, or says that none that reads is there, that nothing changed, and to read `GET` and
/// ask again. The audit line says `moved`. The document names the type. Breaks: answer `exists`;
/// name the pin of the request in place of the one in force.
#[test]
fn a_replace_of_another_identity_is_moved() {
    captured(|kept| async move {
        let tail = "which is not what `pin` says that you saw, so nothing changed. Read `GET`, \
                    decide on what it shows, and ask again with that `pin`, or with null where it \
                    shows none";
        for (in_force, head) in [
            (
                Some(KeyPin::new([9; 32])),
                format!(
                    "the client identity of transfers in force has the pin {}",
                    KeyPin::new([9; 32])
                ),
            ),
            (
                None,
                String::from("no client identity of transfers that reads is in force"),
            ),
        ] {
            let before = audits(&kept.text()).len();
            let maker = Maker::answering(Err(TransferIdentityRefusal::Moved(in_force)));
            let (_dir, state, admin, control) = served(Role::Admin, &maker, STEP);
            let router = crate::testing::router(state, crate::Door::Api);
            let body = format!("{{\"replace\": true, \"pin\": \"{}\"}}", pin_text());
            let answer = call(
                &router,
                post_as(Proof::Token(&admin), body.as_bytes(), true),
            )
            .await;
            assert_eq!(answer.status, StatusCode::CONFLICT, "{answer:?}");
            assert_eq!(answer.kind(), "/problems/transfer-identity-moved");
            assert_eq!(answer.detail(), format!("{head}, {tail}"));
            assert_eq!(answer.retry, None);
            assert!(freed(&control).await);
            let text = kept.text();
            let lines = audits(&text);
            assert_eq!(lines.len(), before + 1);
            assert!(
                lines[before].contains("outcome=\"moved\"")
                    && lines[before].contains("replace=true"),
                "{}",
                lines[before]
            );
        }
    });
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let conflict = &document["paths"][PATH]["post"]["responses"]["409"]["description"];
    assert!(
        conflict
            .as_str()
            .unwrap()
            .contains("`transfer-identity-moved`"),
        "{conflict}"
    );
}
