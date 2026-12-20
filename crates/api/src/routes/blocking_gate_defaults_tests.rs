//! `gate_defaults` of `GET /api/blocking`: the schema that requires each key of the read, the numbers
//! from the gates, and a whole read sent back to `PATCH` and to `POST /api/blocking/check`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use blocklist::gate::Limits;
use serde_json::{Value, json};
use utoipa::OpenApi as _;

use super::patch_blocking_tests::{FILE, ask, call, replaced, running, text};

const JSON: (&str, &str) = ("content-type", "application/json");

fn document() -> Value {
    serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap()
}

/// The sorted names of the keys of `object`.
fn keys(object: &Value) -> Vec<String> {
    let mut keys: Vec<String> = object.as_object().unwrap().keys().cloned().collect();
    keys.sort_unstable();
    keys
}

/// The `required` list of a component, sorted.
fn required(document: &Value, component: &str) -> Vec<String> {
    let mut held: Vec<String> = document["components"]["schemas"][component]["required"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|key| key.as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default();
    held.sort_unstable();
    held
}

/// A `PATCH` with a JSON body, from the socket's own uid.
fn patch(body: &Value) -> Request<Body> {
    ask("PATCH", &[JSON], &body.to_string(), true)
}

/// A check with a JSON body, from the socket's own uid.
fn check(body: &Value) -> Request<Body> {
    let mut request = ask("POST", &[JSON], &body.to_string(), true);
    *request.uri_mut() = "/api/blocking/check".parse().unwrap();
    request
}

/// Each property of `Blocking`, and `gate_defaults`, is required. Break: leave out the call of
/// `require_every_key` in the modifier, or let it skip a key.
#[test]
fn each_key_of_the_read_and_gate_defaults_are_required() {
    use utoipa::PartialSchema as _;
    let document = document();
    let properties = keys(&document["components"]["schemas"]["Blocking"]["properties"]);
    assert_eq!(required(&document, "Blocking"), properties);
    assert!(properties.contains(&String::from("gate_defaults")));
    // The keys of the file, each one, and nothing that the file lacks but `gate_defaults`.
    let file = serde_json::to_value(settings::raw::Blocking::schema()).unwrap();
    let mut wanted = keys(&file["properties"]);
    wanted.push(String::from("gate_defaults"));
    wanted.sort_unstable();
    assert_eq!(properties, wanted);
    // The two groups hold every gate, and each is required.
    for group in ["GateDefaults", "GateLimits"] {
        let schema = &document["components"]["schemas"][group];
        assert_eq!(
            required(&document, group),
            keys(&schema["properties"]),
            "{group}"
        );
    }
    assert_eq!(
        keys(&document["components"]["schemas"]["GateLimits"]["properties"]),
        [
            "max_compiled_bytes",
            "max_count_drift_percent",
            "max_invalid_percent",
            "max_source_bytes",
            "min_rules",
            "min_share_percent"
        ]
    );
}

/// `gate_defaults` is read only: the schema says a body drops it. Break: leave out the call of
/// `read_only` in the modifier.
#[test]
fn gate_defaults_is_read_only_in_the_schema() {
    let document = document();
    assert_eq!(
        document["components"]["schemas"]["GateDefaults"]["readOnly"],
        true
    );
}

/// The body of a patch and the entries of the lists need no new key. Break: add `BlockingPatch` or
/// `BlockingSource` to the components that `require_every_key` fills.
#[test]
fn the_body_of_a_patch_and_its_entries_require_no_new_key() {
    let document = document();
    assert!(required(&document, "BlockingPatch").is_empty());
    assert_eq!(required(&document, "BlockingSource"), ["id"]);
    assert_eq!(required(&document, "BlockingEntry"), ["name"]);
    assert_eq!(required(&document, "BlockingRegex"), ["pattern"]);
    // A whole read sent back is a valid body: `gate_defaults` is an optional member of it, a
    // reference to the read only component. Break: leave it out of `BlockingPatch`.
    let patch = &document["components"]["schemas"]["BlockingPatch"];
    assert_eq!(
        patch["properties"]["gate_defaults"]["$ref"],
        "#/components/schemas/GateDefaults"
    );
    assert!(!required(&document, "BlockingPatch").contains(&String::from("gate_defaults")));
}

/// A body that holds `gate_defaults` alone names no settings once the member is dropped, so a patch
/// and a check refuse it with 400, and the revision does not move. Break: answer 200 for an empty
/// object after the drop.
#[tokio::test]
async fn a_body_of_gate_defaults_alone_names_no_settings() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await.json();
    let body = json!({"gate_defaults": read["gate_defaults"]});
    let before = (running(&manager), text(&manager));
    for request in [patch(&body), check(&body)] {
        let answer = call(&socket, request).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
        assert!(
            answer.json()["detail"]
                .as_str()
                .unwrap()
                .contains("names no settings"),
            "{}",
            answer.body
        );
    }
    assert_eq!((running(&manager), text(&manager)), before);
}

/// The read gives the numbers of `Limits`, field by field. Break: copy a number in
/// `GateLimits::of`, or give it another field of `Limits`.
#[tokio::test]
async fn gate_defaults_are_the_limits_of_the_gates() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let gates = &read.json()["gate_defaults"];
    for (kind, limits) in [
        ("url", Limits::published()),
        ("path", Limits::from_a_file()),
    ] {
        let held = &gates[kind];
        assert_eq!(held["min_rules"], limits.rules, "{kind}");
        assert_eq!(held["max_source_bytes"], limits.bytes, "{kind}");
        assert_eq!(
            held["max_invalid_percent"], limits.invalid_percent,
            "{kind}"
        );
        assert_eq!(held["min_share_percent"], limits.share_percent, "{kind}");
        assert_eq!(held["max_compiled_bytes"], limits.compiled_bytes, "{kind}");
        assert_eq!(
            held["max_count_drift_percent"], limits.drift_percent,
            "{kind}"
        );
    }
}

/// A fresh node, on the file as it ships, reads every key of `Blocking`, and the floor of a path is
/// 1. Break: skip a key of the read, or take `from_a_file` for the `url` group.
#[tokio::test]
async fn a_fresh_node_reads_every_key_and_a_path_floor_of_one() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let read = read.json();
    assert_eq!(keys(&read), required(&document(), "Blocking"));
    assert_eq!(read["gate_defaults"]["path"]["min_rules"], 1);
    assert_eq!(read["gate_defaults"]["url"]["min_rules"], 100);
}

/// A whole read sent back with `gate_defaults` writes the text that the same read writes without it,
/// and a second send makes no revision. Break: leave out the drop in `patch_blocking`.
#[tokio::test]
async fn a_whole_read_sent_back_with_gate_defaults_writes_the_same_text() {
    let mut written = Vec::new();
    for with_the_key in [true, false] {
        let (_dir, state, manager, _) = crate::testing::served();
        replaced(&manager, FILE);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let mut whole = call(&socket, ask("GET", &[], "", true)).await.json();
        assert!(whole.get("gate_defaults").is_some());
        if !with_the_key {
            whole.as_object_mut().unwrap().remove("gate_defaults");
        }
        let before = running(&manager);
        let answer = call(&socket, patch(&whole)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(running(&manager), before + 1);
        let text = text(&manager).unwrap();
        assert!(!text.contains("gate_defaults"), "{text}");
        let again = call(&socket, patch(&whole)).await;
        assert_eq!(again.status, StatusCode::OK, "{}", again.body);
        assert_eq!(running(&manager), before + 1, "a second send is no change");
        written.push(text);
    }
    assert_eq!(written[0], written[1]);
}

/// Whatever `gate_defaults` holds, `PATCH` and `POST /api/blocking/check` judge the read by its
/// settings alone. Break: leave out the drop in `check_blocking`, or judge the member.
#[tokio::test]
async fn gate_defaults_of_other_values_change_no_outcome() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let whole = call(&socket, ask("GET", &[], "", true)).await.json();
    let others = [
        json!({"url": {"min_rules": 0}, "path": {"min_rules": 99999}}),
        json!({}),
        json!(null),
        json!("a word"),
        json!([1, 2]),
        json!(7),
    ];
    let with = |value: &Value| {
        let mut body = whole.clone();
        body["gate_defaults"] = value.clone();
        body
    };
    let before = (running(&manager), text(&manager));
    let wanted = call(&socket, check(&whole)).await;
    assert_eq!(wanted.status, StatusCode::OK, "{}", wanted.body);
    for other in &others {
        let answer = call(&socket, check(&with(other))).await;
        assert_eq!(answer.status, wanted.status, "{other}: {}", answer.body);
        assert_eq!(answer.json(), wanted.json(), "{other}");
    }
    assert_eq!(
        (running(&manager), text(&manager)),
        before,
        "a check writes"
    );

    // The save: each value of the member gives the text that the read gives, in a node of its own.
    let mut texts = Vec::new();
    for value in std::iter::once(&whole["gate_defaults"]).chain(&others) {
        let (_dir, state, manager, _) = crate::testing::served();
        replaced(&manager, FILE);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let answer = call(&socket, patch(&with(value))).await;
        assert_eq!(answer.status, StatusCode::OK, "{value}: {}", answer.body);
        texts.push(text(&manager).unwrap());
    }
    assert!(texts.windows(2).all(|pair| pair[0] == pair[1]), "{texts:?}");
}

/// The text of the file has no `gate_defaults`, and it reads as the file does. Break: answer the
/// text request with the JSON read.
#[tokio::test]
async fn the_text_of_the_file_has_no_gate_defaults() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let answer = call(&socket, ask("GET", &[("accept", "text/plain")], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, FILE);
    assert!(!answer.body.contains("gate_defaults"));
    toml::from_str::<settings::raw::Blocking>(&answer.body).unwrap();
}

/// A read sent back with `gate_defaults` and a member named twice, or two names of one setting, is
/// a 400 on `PATCH` and on the check, though the drop of `gate_defaults` writes the body again from
/// its read, which keeps the last copy alone. The revision and the file do not move. Break: the
/// drop that writes the body again before the check of a name twice. Control: the same body with
/// each name once.
#[tokio::test]
async fn gate_defaults_beside_a_name_twice_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await.json();
    let gates = read["gate_defaults"].to_string();
    let before = (running(&manager), text(&manager));
    for (body, words) in [
        (
            format!(r#"{{"gate_defaults": {gates}, "bypass": ["192.0.2.7"], "bypass": []}}"#),
            "names bypass twice",
        ),
        (
            format!(r#"{{"gate_defaults": {gates}, "bypass": ["192.0.2.7"], "'bypass'": []}}"#),
            "name the same setting",
        ),
    ] {
        let mut check = ask("POST", &[JSON], &body, true);
        *check.uri_mut() = "/api/blocking/check".parse().unwrap();
        for request in [ask("PATCH", &[JSON], &body, true), check] {
            let answer = call(&socket, request).await;
            assert_eq!(
                answer.status,
                StatusCode::BAD_REQUEST,
                "{body}: {}",
                answer.body
            );
            assert!(answer.body.contains(words), "{}", answer.body);
        }
    }
    assert_eq!((running(&manager), text(&manager)), before);
    let once = format!(r#"{{"gate_defaults": {gates}, "bypass": ["192.0.2.7"]}}"#);
    let answer = call(&socket, ask("PATCH", &[JSON], &once, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}
