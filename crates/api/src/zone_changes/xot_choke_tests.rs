//! The one choke point of the refusals of a settings body: on each route that takes one, a JSON
//! body whose text names a setting of transfers over TLS gets no answer, no row of the ledger and
//! no health report that holds any part of it, whichever check refuses it. A whole file sent as
//! text holds its sentinel at a place of transfers over TLS, which the settings refuse in fixed
//! words. Each case has its control, whose refusal repeats the sentinel.

use axum::http::StatusCode;
use serde_json::Value;

use super::tests::send;
use super::xot_tests::{answer, holds, mark, nowhere, pin, served};

const S: &str = "tadoru-sentinel-t50";

/// One request of a case: the method, the path, the content type and the body.
type Asked = (&'static str, &'static str, &'static str, String);

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";

/// Each route that takes a settings body, with a body that names a setting of transfers over TLS
/// and holds `S` where a check repeats it, and its control without such a name. A value of the
/// wrong type has fixed words of its own, so a control holds `S` where a check of a value of the
/// right type repeats it: a mode of `resolution` that is not one.
fn cases() -> Vec<(Asked, Asked)> {
    let both = |method, path, kind, named: String, control: String| {
        ((method, path, kind, named), (method, path, kind, control))
    };
    let server_json = || {
        (
            format!(
                r#"{{"zones.transfer.allow": [{{"from": ["10.0.0.0/8"]}}], "resolution": "{S}"}}"#
            ),
            format!(r#"{{"resolution": "{S}"}}"#),
        )
    };
    // A whole file passes the choke point as it is, so its sentinel is at a place of transfers
    // over TLS, which the settings refuse in fixed words. Its control names another setting.
    let server_text = || {
        (
            format!("[[zones.transfer.allow]]\nfrom = [\"{S}\"]\n"),
            format!("resolution = \"{S}\"\n"),
        )
    };
    let unknown = || {
        (
            format!(r#"{{"{S}": "transfer"}}"#),
            format!(r#"{{"{S}": "x"}}"#),
        )
    };
    let unknown_text = || (format!("transfer = \"{S}\"\n"), format!("{S} = 1\n"));
    let blocking = || {
        (
            format!(r#"{{"gate_defaults": {{"transfer": 1}}, "{S}": [null]}}"#),
            format!(r#"{{"{S}": [null]}}"#),
        )
    };
    let zone = || {
        (
            format!(r#"{{"primary_pins": ["{}"], "{S}": 1}}"#, pin(1)),
            format!(r#"{{"{S}": 1}}"#),
        )
    };
    let deep = || {
        (
            format!(r#"{{"transfer.allow.x.{S}": 1}}"#),
            format!(r#"{{"a.b.c.{S}": 1}}"#),
        )
    };
    let inside = || {
        (
            format!(r#"{{"member.transfer.{S}": 1}}"#),
            format!(r#"{{"member.{S}": 1}}"#),
        )
    };
    let new_zone = || {
        let head = format!(
            r#""id": "new-zone", "name": "{S}..x", "kind": "secondary", "primaries": ["192.0.2.1"]"#
        );
        (
            format!(r#"{{{head}, "primary_pins": ["{}"]}}"#, pin(1)),
            format!("{{{head}}}"),
        )
    };
    let mut all = Vec::new();
    for (method, path) in [("PATCH", "/api/server"), ("POST", "/api/server/check")] {
        let (named, control) = server_json();
        all.push(both(method, path, JSON, named, control));
    }
    for (method, path) in [("PUT", "/api/server"), ("POST", "/api/server/check")] {
        let (named, control) = server_text();
        all.push(both(method, path, TEXT, named, control));
    }
    for (method, path) in [
        ("PATCH", "/api/node"),
        ("POST", "/api/node/check"),
        ("PATCH", "/api/clients"),
        ("POST", "/api/clients/check"),
    ] {
        let (named, control) = unknown();
        all.push(both(method, path, JSON, named, control));
    }
    for (method, path) in [
        ("PUT", "/api/node"),
        ("PUT", "/api/clients"),
        ("PUT", "/api/blocking"),
        ("POST", "/api/blocking/check"),
    ] {
        let (named, control) = unknown_text();
        all.push(both(method, path, TEXT, named, control));
    }
    for (method, path) in [("PATCH", "/api/blocking"), ("POST", "/api/blocking/check")] {
        let (named, control) = blocking();
        all.push(both(method, path, JSON, named, control));
    }
    for (method, path) in [
        ("PATCH", "/api/zones/corp"),
        ("POST", "/api/zones/corp/check"),
    ] {
        for (named, control) in [zone(), deep()] {
            all.push(both(method, path, JSON, named, control));
        }
    }
    for (method, path) in [
        ("PATCH", "/api/zones/catalog"),
        ("POST", "/api/zones/catalog/check"),
    ] {
        let (named, control) = inside();
        all.push(both(method, path, JSON, named, control));
    }
    let (named, control) = new_zone();
    all.push(both("POST", "/api/zones", JSON, named, control));
    all
}

/// The request of `asked`, under the key `key`, so a route that records a refusal records it.
fn request(asked: &Asked, key: &str) -> axum::http::Request<axum::body::Body> {
    let (method, path, kind, body) = asked;
    send(
        method,
        path,
        &[("content-type", kind), ("idempotency-key", key)],
        body,
    )
}

/// Each route that takes a settings body refuses a body that names a setting of transfers over
/// TLS with no part of it in the answer, in a row of the ledger, the rows that the applier writes
/// too, or in the health report, with the status and the type of the refusal. The route maps
/// nothing itself. Controls: each JSON body without such a name, and each whole file with the
/// sentinel in another setting, whose answer repeats it. Breaks: the choke point taken off the
/// router, a route left out of its list, the record of a refusal or the rows of the applier left
/// as they are.
#[tokio::test]
async fn every_route_of_a_settings_body_repeats_no_part_of_it() {
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let cases = cases();
    let rows = mark(&served).1;
    for (at, (named, _)) in cases.iter().enumerate() {
        let (status, refused) = answer(&router, request(named, &format!("named-{at}"))).await;
        assert!(status.is_client_error(), "{named:?}: {status} {refused}");
        assert!(!holds(&refused.to_string(), S), "{named:?}: {refused}");
        let kind = refused["type"].as_str().unwrap_or_default();
        assert!(kind.starts_with("/problems/"), "{named:?}: {refused}");
    }
    // A route that records a refusal under a key recorded one.
    assert!(mark(&served).1 > rows, "no row was recorded");
    nowhere(&served, &router, &logs.text(), S).await;
    for (at, (_, control)) in cases.iter().enumerate() {
        let (status, refused) = answer(&router, request(control, &format!("control-{at}"))).await;
        assert!(status.is_client_error(), "{control:?}: {status} {refused}");
        assert!(holds(&refused.to_string(), S), "{control:?}: {refused}");
    }
}

/// The answer of a refusal keeps its status, its type, its file and the place by the keys of the
/// files, and its row names the file alone. Control: the same refusal without such a name keeps
/// its words. Break: `fixed_document` that drops the type or the status.
#[tokio::test]
async fn the_choke_point_keeps_the_kind_of_a_refusal() {
    let served = served();
    let router = served.router();
    let body = format!(
        r#"{{"primary_pins": ["{}"], "transfer.allow": [{{"from": ["{S}"]}}]}}"#,
        pin(1)
    );
    let (status, refused) = answer(
        &router,
        send(
            "PATCH",
            "/api/zones/corp",
            &[("content-type", JSON), ("idempotency-key", "kind")],
            &body,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["status"], Value::from(422), "{refused}");
    assert_eq!(
        refused["type"], "/problems/invalid-configuration",
        "{refused}"
    );
    assert_eq!(refused["setting"], "transfer.allow[0].from[0]", "{refused}");
    assert_eq!(
        refused["detail"], "is not an address or a subnet. This error repeats no part of the value",
        "{refused}"
    );
    let row = served.manager.last_failure().unwrap().unwrap();
    assert_eq!(
        row.summary,
        "change zones/corp/zone.toml, with its settings left out: the request names a setting \
         of transfers over TLS"
    );
    assert!(!holds(&row.problem.unwrap_or_default(), S));
}

/// A quoted key inside `member` that reads as a key with an index, such as `'zones[123]'`, ends
/// the place of the refusal, so its digits never show as an index. Control: `member.transfer.x`
/// names `member.transfer`. Breaks: the keys of the setting joined as they read, with an index kept
/// after any key.
#[tokio::test]
async fn a_quoted_key_that_reads_as_an_index_ends_the_place() {
    let served = served();
    let router = served.router();
    for (body, place) in [
        (r#"{"member.'zones[123]'.transfer.x": 1}"#, "member"),
        (r#"{"member.transfer.x": 1}"#, "member.transfer"),
    ] {
        let (status, refused) = answer(
            &router,
            send(
                "PATCH",
                "/api/zones/catalog",
                &[("content-type", JSON)],
                body,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["type"], "/problems/zone-key", "{refused}");
        assert_eq!(refused["setting"], place, "{refused}");
        assert!(!refused.to_string().contains("123"), "{refused}");
    }
}

/// A whole file that names `transfer`, as the shipped `server.toml` does in its comments, keeps the
/// words and the place of a refusal of another setting, on the `PUT` and on the text check: the
/// choke point passes a whole file, whose places of transfers over TLS the settings refuse in fixed
/// words. A `PUT` with no type is a whole file too. Breaks: the `PUT` in the list of the choke
/// point, or the text check scanned.
#[tokio::test]
async fn a_whole_file_keeps_the_words_of_another_setting() {
    let served = served();
    let router = served.router();
    // A mode that is not one: its check repeats it, as a value of the wrong type no longer is.
    let text = format!("# a rule of zones.transfer.allow goes below\nresolution = \"{S}\"\n");
    let typed = [("content-type", TEXT)];
    for (method, path, headers) in [
        ("PUT", "/api/server", &typed[..]),
        ("PUT", "/api/server", &[][..]),
        ("POST", "/api/server/check", &typed[..]),
    ] {
        let (status, refused) = answer(&router, send(method, path, headers, &text)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["setting"], "resolution", "{refused}");
        assert!(holds(&refused.to_string(), S), "{refused}");
    }
}

/// A setting past 64 bytes and three parts that does not read, with an index that the caller wrote
/// in it, shows that index nowhere: not in the `setting` of the answer, a row of the ledger, the
/// health report or a log line, on the JSON routes of `server.toml` and of a zone. The refusal
/// keeps its status and its type. Control: the same setting without a name of transfers over TLS
/// repeats the start of its name, with the index. Break: the place of the refusal of too many
/// parts kept as the editor gave it.
#[tokio::test]
async fn an_index_that_the_caller_wrote_never_shows() {
    const INDEX: &str = "4815162342";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let tail = "x.".repeat(40);
    for (at, (path, setting)) in [
        (
            "/api/server",
            format!("zones.transfer.allow[{INDEX}].{tail}y"),
        ),
        (
            "/api/server/check",
            format!("zones.transfer.allow[{INDEX}].{tail}y"),
        ),
        (
            "/api/zones/corp",
            format!("transfer.allow[{INDEX}].{tail}y"),
        ),
        (
            "/api/zones/corp/check",
            format!("transfer.allow[{INDEX}].{tail}y"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let method = if path.ends_with("check") {
            "POST"
        } else {
            "PATCH"
        };
        let body = serde_json::json!({ setting: 1 }).to_string();
        let key = format!("index-{at}");
        let headers = [("content-type", JSON), ("idempotency-key", key.as_str())];
        let (status, refused) = answer(&router, send(method, path, &headers, &body)).await;
        assert!(status.is_client_error(), "{path}: {status} {refused}");
        assert_eq!(refused["status"], Value::from(status.as_u16()), "{refused}");
        let kind = refused["type"].as_str().unwrap_or_default();
        assert!(kind.starts_with("/problems/"), "{path}: {refused}");
        assert!(!refused.to_string().contains(INDEX), "{path}: {refused}");
    }
    nowhere(&served, &router, &logs.text(), INDEX).await;
    let body = serde_json::json!({ format!("a.b[{INDEX}].{tail}y"): 1 }).to_string();
    let (status, refused) = answer(
        &router,
        send("PATCH", "/api/server", &[("content-type", JSON)], &body),
    )
    .await;
    assert!(status.is_client_error(), "{status} {refused}");
    assert!(refused.to_string().contains(INDEX), "{refused}");
}

/// A refusal whose words pass the bound of the problem documents that the choke point reads, such
/// as the `zone-key` of a key of 70 000 bytes inside `member`, keeps its status, its type and its
/// title on the check and the `PATCH` of a zone, with fixed words: the refusal has them before it
/// is serialized. Control: the same body without a name of transfers over TLS keeps its long
/// words. Break: the problem serialized as it is, so the choke point reads no document past its
/// bound and keeps the status alone.
#[tokio::test]
async fn a_long_refusal_keeps_its_status_and_its_type() {
    let served = served();
    let router = served.router();
    let long = "k".repeat(70_000);
    for (method, path) in [
        ("POST", "/api/zones/catalog/check"),
        ("PATCH", "/api/zones/catalog"),
    ] {
        let named = serde_json::json!({ format!("member.{long}"): "transfer" }).to_string();
        let (status, refused) = answer(
            &router,
            send(method, path, &[("content-type", JSON)], &named),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert_eq!(refused["status"], Value::from(422), "{path}");
        assert_eq!(refused["type"], "/problems/zone-key", "{path}");
        assert_eq!(
            refused["title"], "PATCH does not change this setting",
            "{path}"
        );
        assert_eq!(refused["detail"], crate::pin_shape::RAW_WORDS, "{path}");
        assert!(!refused.to_string().contains(&long[..64]), "{path}");
        let control = serde_json::json!({ format!("member.{long}"): "x" }).to_string();
        let (status, refused) = answer(
            &router,
            send(method, path, &[("content-type", JSON)], &control),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert_eq!(refused["type"], "/problems/zone-key", "{path}");
        assert!(
            refused["detail"]
                .as_str()
                .unwrap_or_default()
                .contains(&long),
            "{path}"
        );
    }
}
