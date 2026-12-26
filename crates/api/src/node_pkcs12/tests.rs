//! `PUT /api/node/pkcs12` against a scripted task in place of the binary: the roles, the checks of
//! the request, each answer of the task, and no password in any ask of the command or answer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Reload, Role};
use tower::ServiceExt as _;

use super::*;
use crate::node_secrets::{Pkcs12Done, SecretControl};

const PATH: &str = "/api/node/pkcs12";
const PASSWORD: &str = "MARKER-pkcs12-7d1e";
/// The bound of every wait of these tests.
const DEADLINE: Duration = Duration::from_secs(10);

/// What the scripted task saw of one ask: the file, the payload as `Debug` shows it, the caller.
#[derive(Debug, Clone)]
struct Seen {
    file: PathBuf,
    payload: String,
    password: String,
    actor: String,
}

/// The task of a test: the answers to give in order, `None` to drop the reply.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Option<Pkcs12Answer>>>,
    seen: Mutex<Vec<Seen>>,
    /// Run once by the task before it replies, as a change that lands while the task works.
    before_reply: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn scripted(state: ApiState) -> (ApiState, Arc<Script>) {
    let (control, mut asks) = SecretControl::channel();
    let script = Arc::new(Script::default());
    let answering = Arc::clone(&script);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let SecretAsk::Pkcs12(ask) = ask else {
                continue;
            };
            let Pkcs12Ask {
                file,
                password,
                payload,
                actor,
                reply,
                permit,
                keep,
                ..
            } = *ask;
            answering.seen.lock().unwrap().push(Seen {
                file,
                payload: format!("{payload:?}"),
                password: password.expose().to_owned(),
                actor,
            });
            let answer = answering.answers.lock().unwrap().pop_front();
            let hook = answering.before_reply.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            drop((permit, keep));
            match answer.unwrap_or_else(|| {
                Some(Ok(Pkcs12Done {
                    revision: tadoru_core::Revision::new(7),
                    command: config::CommandId::new("api:pair"),
                    reload: Reload::Served,
                }))
            }) {
                Some(answer) => {
                    let _ = reply.send(answer);
                }
                None => drop(reply),
            }
        }
    });
    let state = ApiState {
        node_secrets: Some(control.with_wait(Duration::from_secs(3))),
        ..state
    };
    (state, script)
}

fn served(role: Role) -> (tempfile::TempDir, axum::Router, String, Arc<Script>) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let (state, script) = scripted(state);
    (
        dir,
        crate::testing::router(state, crate::Door::Api),
        token,
        script,
    )
}

fn body(file: &str, password: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "file": file, "password": password })).unwrap()
}

fn put(token: Option<&str>, body: &[u8], headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method("PUT")
        .uri(PATH)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::from(body.to_vec())).unwrap()
}

async fn call(router: &axum::Router, request: Request<Body>) -> (StatusCode, String, String) {
    let response = tokio::time::timeout(DEADLINE, router.clone().oneshot(request))
        .await
        .expect("the route answered within the deadline")
        .unwrap();
    let status = response.status();
    let headers = format!("{:?}", response.headers());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn kind(body: &str) -> String {
    let kind = serde_json::from_str::<serde_json::Value>(body).unwrap()["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    kind.strip_prefix("/problems/").unwrap_or(&kind).to_owned()
}

/// An admin changes, an operator and a viewer are refused, and no credential is 401. On the
/// socket, the kernel's word with no credential changes as `uid:N`. Break: the right to change the
/// node in the row of the guard.
#[tokio::test]
async fn each_role_gets_what_its_row_says() {
    for (role, expected) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::FORBIDDEN),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, router, token, script) = served(role);
        let (status, _, answer) =
            call(&router, put(None, &body("/srv/b.p12", PASSWORD), &[])).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{role:?}: {answer}");
        let (status, _, answer) = call(
            &router,
            put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]),
        )
        .await;
        assert_eq!(status, expected, "{role:?}: {answer}");
        assert_eq!(
            script.seen.lock().unwrap().len(),
            usize::from(role == Role::Admin)
        );
    }
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let (state, script) = scripted(state);
    let router = crate::testing::router(state, crate::Door::Socket);
    let mut request = put(None, &body("/srv/b.p12", PASSWORD), &[]);
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, answer) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(script.seen.lock().unwrap()[0].actor, "uid:998");
}

/// The checks of the request, each before the task: `Idempotency-Key` 400, a password past 1,024
/// bytes 413, a body that is not JSON 415, an empty password 422 `invalid-secret`, a relative path
/// 422 `invalid-configuration` naming `tls_pkcs12_file`, and a body that does not read 400 with
/// nothing of it. Break: let `Idempotency-Key` through.
#[tokio::test]
async fn each_check_of_the_request_refuses_before_the_task() {
    let (_dir, router, token, script) = served(Role::Admin);
    let long = "x".repeat(1025);
    let cases: Vec<(Request<Body>, StatusCode, &str)> = vec![
        (
            put(
                Some(&token),
                &body("/srv/b.p12", PASSWORD),
                &[("idempotency-key", "k")],
            ),
            StatusCode::BAD_REQUEST,
            "bad-request",
        ),
        (
            put(Some(&token), &body("/srv/b.p12", &long), &[]),
            StatusCode::PAYLOAD_TOO_LARGE,
            "secret-too-long",
        ),
        (
            put(Some(&token), &body("/srv/b.p12", ""), &[]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
        ),
        (
            put(Some(&token), &body("srv/b.p12", PASSWORD), &[]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-configuration",
        ),
        (
            put(
                Some(&token),
                format!(r#"{{"file":"/srv/b.p12","password":"{PASSWORD}","x":1}}"#).as_bytes(),
                &[],
            ),
            StatusCode::BAD_REQUEST,
            "unreadable-body",
        ),
    ];
    for (request, status, expected) in cases {
        let (got, _, answer) = call(&router, request).await;
        assert_eq!(
            (got, kind(&answer).as_str()),
            (status, expected),
            "{answer}"
        );
        assert!(!answer.contains(PASSWORD), "{answer}");
        if expected == "invalid-configuration" {
            assert!(answer.contains("tls_pkcs12_file"), "{answer}");
        }
    }
    let mut request = put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]);
    request.headers_mut().insert(
        "content-type",
        axum::http::HeaderValue::from_static("text/plain"),
    );
    let (status, _, _) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(script.seen.lock().unwrap().is_empty());
}

/// Each answer of the task maps to its status and type, and a reply that never comes is
/// `secret-uncertain` with words that name no key. Break: answer `still-writing` for a lost reply.
#[tokio::test]
async fn each_answer_of_the_task_maps_to_its_problem() {
    let (_dir, router, token, script) = served(Role::Admin);
    let cases: Vec<(Option<Pkcs12Answer>, StatusCode, &str)> = vec![
        (
            Some(Err(Pkcs12Failed::InPlace {
                revision: tadoru_core::Revision::new(4),
            })),
            StatusCode::CONFLICT,
            "pkcs12-in-place",
        ),
        (
            Some(Err(Pkcs12Failed::SameFile)),
            StatusCode::CONFLICT,
            "pkcs12-same-file",
        ),
        (
            Some(Err(Pkcs12Failed::Superseded {
                file_changed: false,
            })),
            StatusCode::CONFLICT,
            "pkcs12-superseded",
        ),
        (
            Some(Err(Pkcs12Failed::Pending(String::from("it waits")))),
            StatusCode::CONFLICT,
            "pkcs12-pending",
        ),
        (
            Some(Err(Pkcs12Failed::Busy)),
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
        ),
        (
            Some(Err(Pkcs12Failed::LockMissing)),
            StatusCode::SERVICE_UNAVAILABLE,
            "secret-unwritten",
        ),
        (
            Some(Err(Pkcs12Failed::Uncertain {
                command: config::CommandId::new("api:pair"),
            })),
            StatusCode::SERVICE_UNAVAILABLE,
            "secret-uncertain",
        ),
        (
            Some(Err(Pkcs12Failed::Command(config::CommandError::Moved {
                base: tadoru_core::Revision::new(3),
            }))),
            StatusCode::SERVICE_UNAVAILABLE,
            "configuration-moving",
        ),
        (
            Some(Err(Pkcs12Failed::Refused(String::from(
                "node.toml: tls_pkcs12_file names /srv/b.p12, which does not open",
            )))),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-configuration",
        ),
        (None, StatusCode::SERVICE_UNAVAILABLE, "secret-uncertain"),
    ];
    for (answer, status, expected) in cases {
        script.answers.lock().unwrap().push_back(answer);
        let (got, headers, body) = call(
            &router,
            put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]),
        )
        .await;
        assert_eq!((got, kind(&body).as_str()), (status, expected), "{body}");
        assert!(!body.contains("Idempotency-Key"), "{body}");
        if expected == "busy" {
            assert!(headers.contains("retry-after"), "{headers}");
        }
        if expected == "secret-unwritten" {
            assert!(body.contains("prune.lock"), "{body}");
        }
    }
    let (status, _, body) = call(
        &router,
        put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["revision"], 7);
    assert_eq!(answer["command"], "api:pair");
    assert_eq!(answer["reload"], "served");
}

/// The command holds the path and no byte of the password, and the task gets the password as
/// sent. Break: put the password in the payload.
#[tokio::test]
async fn the_command_holds_the_path_and_no_password() {
    let (_dir, router, token, script) = served(Role::Admin);
    let (status, _, answer) = call(
        &router,
        put(Some(&token), &body("/srv/tls/b.p12", PASSWORD), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let seen = script.seen.lock().unwrap()[0].clone();
    assert_eq!(seen.file, PathBuf::from("/srv/tls/b.p12"));
    assert_eq!(seen.password, PASSWORD);
    assert!(seen.payload.contains("/srv/tls/b.p12"), "{}", seen.payload);
    assert!(!seen.payload.contains(PASSWORD), "{}", seen.payload);
    assert!(
        seen.payload.contains("tls_certificate_file"),
        "{}",
        seen.payload
    );
}

/// A `server.toml` whose `[zones]` lets every address ask and every address of IPv4 transfer.
const OPEN: &str = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                    [[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n";

/// The `200` carries `warnings` of the revision that runs, present though empty, and
/// `waits_for_restart` where a setting waits, as the answer of a save does. A server that holds an
/// open transfer rule over a zone warns, and a saved `retention_days` that the start did not hand
/// the log waits. The open rules land while the task works, so the list is of the revision at the
/// answer. Breaks: leave `warnings` out, answer an empty `waits_for_restart`, or read the
/// warnings before the ask.
#[tokio::test]
async fn the_answer_lists_the_warnings_and_what_waits_for_a_restart() {
    let (_dir, mut state, manager, token) = crate::testing::served_as(Role::Admin);
    let snapshot = state.live.snapshot();
    state.serving = Some(Arc::new(arc_swap::ArcSwap::from_pointee(
        tadoru_core::Serving {
            metrics: snapshot.node.metrics_listen(),
            udp_workers: std::collections::BTreeMap::new(),
            devices: std::collections::BTreeMap::new(),
            clock_grace: snapshot.node.clock_grace(),
            telemetry: Some(snapshot.node.telemetry_served()),
            retention: Some(snapshot.server.retention_served()),
        },
    )));
    let (state, script) = scripted(state);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, _, answer) = call(
        &router,
        put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let plain: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(plain["warnings"], serde_json::json!([]), "{answer}");
    assert!(plain.get("waits_for_restart").is_none(), "{answer}");

    manager
        .submit(
            config::Command {
                id: tadoru_core::CommandId::new("zones").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    config::Payload::CreateFile {
                        path: "zones/home/zone.toml".into(),
                        content: String::from("name = \"home.example\"\n"),
                    },
                    config::Payload::CreateFile {
                        path: "zones/home/records.zone".into(),
                        content: String::from(
                            "$TTL 300\n@ IN SOA ns.home.example. admin.home.example. ( 1 3600 \
                             600 604800 300 )\n@ IN NS ns.home.example.\nns IN A 192.0.2.2\n",
                        ),
                    },
                ]),
            },
            tadoru_core::UnixSeconds::new(1000),
        )
        .unwrap();
    // The open rules land while the task works, after the route took the ask and before the
    // task replies, so only a read made when the answer is made lists the warning.
    let landing = Arc::clone(&manager);
    *script.before_reply.lock().unwrap() = Some(Box::new(move || {
        landing
            .submit(
                config::Command {
                    id: tadoru_core::CommandId::new("open").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: "server.toml".into(),
                        content: format!("retention_days = 7\n{OPEN}"),
                    },
                },
                tadoru_core::UnixSeconds::new(2000),
            )
            .unwrap();
    }));
    let (status, _, answer) = call(
        &router,
        put(Some(&token), &body("/srv/b.p12", PASSWORD), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let warnings = serde_json::to_value(state.live.warnings()).unwrap();
    assert_eq!(warnings.as_array().unwrap().len(), 1, "{warnings}");
    assert_eq!(answer["warnings"], warnings, "{answer}");
    assert_eq!(
        answer["waits_for_restart"],
        serde_json::json!(["retention_days"]),
        "{answer}"
    );
}

/// The schema marks `warnings` required and names `waits_for_restart`, which is not required.
/// Break: take `warnings` out of the answer type.
#[test]
fn the_schema_names_both_members() {
    let document =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let schema = &document["components"]["schemas"]["Pkcs12Changed"];
    let required = schema["required"].as_array().unwrap();
    assert!(
        required.contains(&serde_json::json!("warnings")),
        "{schema}"
    );
    assert!(
        !required.contains(&serde_json::json!("waits_for_restart")),
        "{schema}"
    );
    assert!(
        schema["properties"].get("waits_for_restart").is_some(),
        "{schema}"
    );
}
