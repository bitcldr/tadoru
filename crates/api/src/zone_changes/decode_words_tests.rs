//! A value of the wrong type of each kind of setting, through each route that takes a settings
//! body: the `PATCH` and the JSON check of each file, the text check and the whole-file `PUT`,
//! `PATCH /api/zones/{id}` and its check, and `POST /api/zones`. No answer, row of the ledger or
//! `last_failure` of the health report repeats any part of the value.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::tests::{post, send};
use super::xot_tests::{answer, holds, mark, nowhere, served};

const S: &str = "tadoru-sentinel-dw";

/// The JSON values of the wrong type of each kind of setting of each file, with their places:
/// a number, a list, a flag, a string, a table, an array of tables and a date.
fn wrong_members() -> Vec<(&'static str, Value, &'static str)> {
    vec![
        ("server", json!({"max_retries": S}), "max_retries"),
        ("server", json!({"forwarders": S}), "forwarders"),
        ("server", json!({"aggressive_nsec": S}), "aggressive_nsec"),
        ("server", json!({"resolution": [S]}), "resolution"),
        (
            "server",
            json!({"zones.default_ttl": [S]}),
            "zones.default_ttl",
        ),
        (
            "server",
            json!({"forward": [{"suffix": [S]}]}),
            "forward[0].suffix",
        ),
        (
            "server",
            json!({"negative_trust_anchor": [{"suffix": "a.example", "until": [S]}]}),
            "negative_trust_anchor[0].until",
        ),
        ("node", json!({"listen": S}), "listen"),
        ("blocking", json!({"enabled": S}), "enabled"),
        ("blocking", json!({"refresh_hours": [S]}), "refresh_hours"),
        (
            "clients",
            json!({"client": [{"name": [S]}]}),
            "client[0].name",
        ),
    ]
}

/// The status, the place and the words of a refusal of a value of the wrong type: 422, the
/// place of the setting, fixed words that name the kind of the fault, and no part of the value.
fn refused_at(status: StatusCode, refused: &Value, place: &str) {
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!(place), "{refused}");
    let detail = refused["detail"].as_str().unwrap_or_default();
    assert!(detail.ends_with(settings::xot_input::NO_PART), "{refused}");
    assert!(!holds(&refused.to_string(), S), "{refused}");
}

/// A value of the wrong type of each kind of setting of each file is refused at its place, with
/// fixed words and no part of the value, on `PATCH` and on the JSON check, and no row of the
/// ledger, no `last_failure` of the health and no summary holds it. The check records no row.
/// Control: a value of the type of its setting is applied. Break: the words of serde in
/// `unparsable` (every answer fails), or the summary of a change with its value (the rows fail).
#[tokio::test]
async fn a_value_of_a_wrong_type_shows_in_no_output() {
    let served = served();
    let router = served.router();
    let json = [("content-type", "application/json")];
    for (file, body, place) in wrong_members() {
        let rows = mark(&served).1;
        let (status, checked) = answer(
            &router,
            send(
                "POST",
                &format!("/api/{file}/check"),
                &json,
                &body.to_string(),
            ),
        )
        .await;
        refused_at(status, &checked, place);
        assert_eq!(mark(&served).1, rows, "the check recorded a row");
        let (status, refused) = answer(
            &router,
            send("PATCH", &format!("/api/{file}"), &json, &body.to_string()),
        )
        .await;
        refused_at(status, &refused, place);
        assert_eq!(mark(&served).1, rows + 1, "{refused}");
        let failure = served.manager.last_failure().unwrap().unwrap();
        assert!(
            failure.summary.ends_with("with its value left out"),
            "{}",
            failure.summary
        );
    }
    // A zone: its `PATCH` and its check.
    for (method, path) in [
        ("POST", "/api/zones/corp/check"),
        ("PATCH", "/api/zones/corp"),
    ] {
        let body = json!({"min_refresh": S}).to_string();
        let (status, refused) = answer(&router, send(method, path, &json, &body)).await;
        refused_at(status, &refused, "min_refresh");
    }
    nowhere(&served, &router, "", S).await;
    let (status, body) = answer(
        &router,
        send("PATCH", "/api/server", &json, r#"{"max_retries": 4}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A whole file with a value of the wrong type is refused at its place with fixed words, on the
/// text check and on a `PUT` of each file, and neither the answer, the row nor the health holds
/// the value. The row of a `PUT` names the file. Break: the words of serde in `unparsable`.
#[tokio::test]
async fn a_whole_file_of_a_wrong_type_shows_in_no_output() {
    let served = served();
    let router = served.router();
    let plain = [("content-type", "text/plain; charset=utf-8")];
    for (file, text, place) in [
        ("server", format!("max_retries = \"{S}\"\n"), "max_retries"),
        (
            "server",
            String::from("edns_answer_payload = 4242424242424\n"),
            "edns_answer_payload",
        ),
        ("node", format!("listen = \"{S}\"\n"), "listen"),
        ("blocking", format!("enabled = \"{S}\"\n"), "enabled"),
        ("clients", format!("client = \"{S}\"\n"), "client"),
    ] {
        for method_path in [
            ("POST", format!("/api/{file}/check")),
            ("PUT", format!("/api/{file}")),
        ] {
            let (status, refused) =
                answer(&router, send(method_path.0, &method_path.1, &plain, &text)).await;
            refused_at(status, &refused, place);
            assert!(!refused.to_string().contains("4242424242"), "{refused}");
        }
        let failure = served.manager.last_failure().unwrap().unwrap();
        assert_eq!(failure.summary, format!("replace {file}.toml"));
        assert!(!failure.problem.unwrap_or_default().contains("4242424242"));
    }
    nowhere(&served, &router, "", S).await;
}

/// A JSON body of a typed route with a value of the wrong type is refused with fixed words, the
/// kind of the fault and the line and column, and no part of the value: `POST /api/zones` with a
/// wrong type of a number, a choice and a list. Control: an unknown field keeps the words of
/// serde, which name the field. Break: the words of serde in `json_of`.
#[tokio::test]
async fn a_typed_body_of_a_wrong_type_repeats_no_value() {
    let served = served();
    let router = served.router();
    let zone = |extra: Value| {
        let mut body = json!({"id": "new", "name": "new.example", "kind": "primary"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body.to_string()
    };
    for extra in [
        json!({"max_members": S}),
        json!({"serial": S}),
        json!({"kind": S}),
        json!({"addresses": [S]}),
        json!({"name_server": [S]}),
    ] {
        let (status, refused) = answer(&router, post(&zone(extra.clone()), &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        let detail = refused["detail"].as_str().unwrap_or_default();
        assert!(detail.starts_with("a member of the body "), "{refused}");
        assert!(detail.contains(". At line 1, column "), "{refused}");
        assert!(!holds(&refused.to_string(), S), "{extra}: {refused}");
    }
    let (status, refused) = answer(&router, post(&zone(json!({"nosuch": 1})), &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    let detail = refused["detail"].as_str().unwrap_or_default();
    assert!(detail.starts_with("unknown field `nosuch`"), "{refused}");
    nowhere(&served, &router, "", S).await;
}
