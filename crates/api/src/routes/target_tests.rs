//! Each event of the routes that lived in `routes.rs` keeps the target `api::routes`, which an
//! operator reads in `/api/logs` and names in a filter of the log. The routes moved into files of
//! their own, where the default target would be the path of the new module, so each event names
//! its target as a literal. A scan of the source holds every event of those files, and a run of
//! the routes holds the lines that a served router writes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};

use super::tests::{call, redeem_as, signed};

/// The target that the events of these files keep.
const TARGET: &str = "api::routes";

/// The files under `src/` whose events keep [`TARGET`]: the files that the routes of `routes.rs`
/// moved into. Each one must be there and hold at least one event.
const FILES: &[&str] = &[
    "routes/accounts.rs",
    "routes/blocking_sources.rs",
    "routes/blocking_state.rs",
    "routes/files.rs",
    "routes/first_admin.rs",
    "routes/health.rs",
    "routes/queries.rs",
    "routes/revisions.rs",
    "routes/session.rs",
    "routes/tokens.rs",
];

/// The levels of an event of `tracing`.
const LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// The macros of `tracing` that take a target as their first argument: an event of each level,
/// `event!`, `span!` and a span of each level, such as `info_span!`.
fn macros() -> Vec<String> {
    let mut names: Vec<String> = LEVELS.iter().map(|level| (*level).to_owned()).collect();
    names.push("event".to_owned());
    names.push("span".to_owned());
    names.extend(LEVELS.iter().map(|level| format!("{level}_span")));
    names
}

/// The text of `file` under `src/`, with each line that is a comment blanked.
fn source(file: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{} does not read: {error}", path.display()))
        .lines()
        .map(|line| match line.trim_start().starts_with("//") {
            true => "",
            false => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each event or span of `text` as its line number and the text after its opening bracket. An
/// event is `info!(` and the like, `event!(`, `span!(` or `info_span!(` and the like, with or
/// without `tracing::` before it, and its arguments can span lines.
fn events(text: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for name in macros() {
        let call = format!("{name}!(");
        for (at, _) in text.match_indices(&call) {
            let before = text[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let line = text[..at].matches('\n').count() + 1;
            found.push((line, text[at + call.len()..].trim_start()));
        }
    }
    found.sort_by_key(|(line, _)| *line);
    found
}

/// Each `#[instrument]` of `text`, with or without `tracing::`, as its line number and its text up
/// to the closing bracket, which can span lines.
fn instruments(text: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for head in ["#[instrument", "#[tracing::instrument"] {
        for (at, _) in text.match_indices(head) {
            let rest = &text[at..];
            let end = rest.find(']').map_or(rest.len(), |end| end + 1);
            found.push((text[..at].matches('\n').count() + 1, &rest[..end]));
        }
    }
    found.sort_by_key(|(line, _)| *line);
    found
}

/// Every event and span of the files of the routes names `target: "api::routes"` first, and every
/// `#[instrument]` names `target = "api::routes"`. Break: drop the literal from any one event of
/// these files.
#[test]
fn each_event_of_the_routes_names_the_target_of_routes() {
    let literal = format!("target: \"{TARGET}\",");
    let mut faults = Vec::new();
    for file in FILES {
        let text = source(file);
        let found = events(&text);
        assert!(
            !found.is_empty(),
            "{file} holds no event, so the scan reads nothing there"
        );
        for (line, rest) in found {
            if !rest.starts_with(&literal) {
                faults.push(format!("src/{file}:{line}"));
            }
        }
        for (line, attribute) in instruments(&text) {
            if !attribute.contains(&format!("target = \"{TARGET}\"")) {
                faults.push(format!("src/{file}:{line}"));
            }
        }
    }
    assert!(
        faults.is_empty(),
        "these events do not name {literal}: {faults:?}"
    );
}

/// The scan finds an event that spans lines and one with no `tracing::`, and passes over a word
/// that only ends like a level. It finds `event!`, `span!` and a span of a level too, and each
/// `#[instrument]`.
#[test]
fn the_scan_reads_each_form_of_an_event() {
    let text = "tracing::info!(\n    target: \"api::routes\",\n    \"a\"\n);\nwarn!(%e, \"b\");\nnot_info!(x);\n";
    let found = events(text);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].0, 1);
    assert!(found[0].1.starts_with("target: \"api::routes\","));
    assert_eq!(found[1].0, 5);
    assert!(found[1].1.starts_with("%e"));
    let text = "tracing::event!(Level::INFO, \"a\");\nspan!(Level::INFO, \"b\");\n\
                let _s = tracing::info_span!(target: \"api::routes\", \"c\");\n";
    let found = events(text);
    let lines: Vec<usize> = found.iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [1, 2, 3], "{found:?}");
    assert!(found[2].1.starts_with("target: \"api::routes\","));
    let text = "#[instrument(skip(state))]\nfn a() {}\n#[tracing::instrument(\n    target = \"api::routes\"\n)]\nfn b() {}\n";
    let found = instruments(text);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!((found[0].0, found[1].0), (1, 3));
    assert!(!found[0].1.contains("target"));
    assert!(found[1].1.contains("target = \"api::routes\""));
}

/// The target of each line of the captured JSON log whose message is `message`.
fn targets_of(kept: &crate::testing::Kept, message: &str) -> Vec<String> {
    kept.text()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["fields"]["message"] == message)
        .map(|line| line["target"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// A signed request with a JSON body.
fn json(method: &str, uri: &str, body: &str) -> Request<Body> {
    signed()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// A signed request with no body.
fn bare(method: &str, uri: &str) -> Request<Body> {
    signed()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

/// The lines that a served router writes for the switch of the blocking carry the target
/// `api::routes`, and no other. Break: drop the literal target of any one of these events from
/// `routes/blocking_state.rs`.
#[tokio::test]
async fn the_lines_of_the_switch_carry_the_target_of_routes() {
    let (kept, _guard) = crate::testing::capture_as(true);
    let (_dir, router, _) = super::tests::served();
    let steps = [
        (
            json(
                "PUT",
                "/api/blocking/state",
                r#"{"disabled": true, "seconds": 600}"#,
            ),
            "the switch turned blocking off for a while",
        ),
        (
            json("PUT", "/api/blocking/state", r#"{"disabled": true}"#),
            "the switch turned blocking off until an enable",
        ),
        (
            json("PUT", "/api/blocking/state", r#"{"disabled": false}"#),
            "the switch is on again",
        ),
    ];
    for (request, message) in steps {
        let (status, body) = call(&router, request).await;
        assert!(status.is_success(), "{message}: {status} {body}");
        assert_eq!(targets_of(&kept, message), [TARGET], "{message}");
    }
}

/// The line of a refresh that an operator asks for carries the target `api::routes`. Break: drop
/// the literal target of that event from `routes/blocking_sources.rs`.
#[tokio::test]
async fn the_line_of_an_asked_refresh_carries_the_target_of_routes() {
    let (kept, _guard) = crate::testing::capture_as(true);
    let server = crate::list_upload::testing::server(
        "[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n",
        &[("blocklists/a.txt", "ads.example.com\n")],
    );
    let (status, body) = call(
        &server.router,
        bare("POST", "/api/blocking/sources/a/refresh"),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        targets_of(
            &kept,
            "an operator asked for a blocklist source to be read now"
        ),
        [TARGET]
    );
}

/// The lines that a served router writes for the accounts and the tokens carry the target
/// `api::routes`, and no other. Break: drop the literal target of any one of these events, once its
/// route lives in a file of its own.
#[tokio::test]
async fn the_lines_of_the_accounts_and_the_tokens_carry_the_target_of_routes() {
    let (kept, _guard) = crate::testing::capture_as(true);
    let (_dir, state, _manager, _token) = crate::testing::served();
    let auth = state.auth.clone();
    let router = crate::testing::router(state, crate::Door::Socket);
    let made = json("POST", "/api/accounts", r#"{"name":"bob","role":"viewer"}"#);
    let (status, body) = call(&router, made).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(targets_of(&kept, "an account was made"), [TARGET]);
    let made: serde_json::Value = serde_json::from_str(&body).unwrap();
    let account = format!("/api/accounts/{}", made["id"].as_str().unwrap());
    let password = format!("{account}/password");
    let steps = [
        (
            json("PATCH", &account, r#"{"display":"Bob"}"#),
            "an account changed",
        ),
        (
            super::tests::person(&auth)
                .method("PUT")
                .uri(&password)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"password":"a long enough passphrase","proof":{"password":"a long enough passphrase"}}"#,
                ))
                .unwrap(),
            "a password was set",
        ),
        (bare("DELETE", &account), "an account was removed"),
        (
            super::tests::person(&auth)
                .method("POST")
                .uri("/api/tokens")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"label":"a script","proof":{"password":"a long enough passphrase"}}"#,
                ))
                .unwrap(),
            "an API token was created",
        ),
    ];
    let mut token = String::new();
    for (request, message) in steps {
        let (status, body) = call(&router, request).await;
        assert!(status.is_success(), "{message}: {status} {body}");
        if message == "an API token was created" {
            let created: serde_json::Value = serde_json::from_str(&body).unwrap();
            token = created["id"].as_str().unwrap().to_owned();
        }
        assert_eq!(targets_of(&kept, message), [TARGET], "{message}");
    }
    let (status, body) = call(&router, bare("DELETE", &format!("/api/tokens/{token}"))).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(targets_of(&kept, "an API token was revoked"), [TARGET]);
}

/// The lines of a setup and of a failed login carry the target `api::routes`. Break: drop the
/// literal target of either event, once its route lives in a file of its own.
#[tokio::test]
async fn the_lines_of_a_setup_and_a_login_carry_the_target_of_routes() {
    let (kept, _guard) = crate::testing::capture_as(true);
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        targets_of(&kept, "the first administrator was created"),
        [TARGET]
    );

    let login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"user":"alice","password":"not the passphrase"}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, login).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(targets_of(&kept, "a login failed"), [TARGET]);
}
