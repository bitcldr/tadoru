use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use serde_json::{Value, json};
use tadoru_core::Role;

use super::*;
use crate::zones::tests::call;

const ASK: &str = "000102030405060708090a0b0c0d0e0f";

/// The two handlers with no guard before them, at `door`.
fn unguarded_at(state: ApiState, door: Door) -> Router {
    let router = Router::new()
        .route(CHECK_PATH, post(check))
        .route(PATH, post(decide))
        .with_state(state)
        .layer(Extension(door));
    match door {
        Door::Socket => router,
        Door::Api | Door::Console => router.layer(axum::middleware::map_request(remote)),
    }
}

/// The peer that the guard gives a request of a door of the network.
async fn remote(mut request: axum::extract::Request) -> axum::extract::Request {
    let peer = std::net::SocketAddr::from(([192, 0, 2, 9], 40000));
    let peer = tadoru_core::PeerAddress::new(peer).unwrap();
    let client = peer.ip();
    let remote = crate::guard::Remote { peer, client };
    request.extensions_mut().insert(remote);
    request
}

/// A request of `path` with `body`, the bearer `token` and the kernel's word of `uid`.
fn asks(path: &str, body: &Value, token: Option<&str>, uid: Option<u32>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::from(body.to_string())).unwrap();
    if let Some(uid) = uid {
        request.extensions_mut().insert(Local { uid, pid: None });
    }
    request
}

fn both() -> [(&'static str, Value); 2] {
    let decide = json!({"apex": "a.test", "action": "serve", "confirm": "A.test.", "ask": ASK});
    [(CHECK_PATH, json!({"apex": "a.test"})), (PATH, decide)]
}

/// The code of the problem in `body`.
fn code(body: &str) -> String {
    let body: Value = serde_json::from_str(body).unwrap();
    let code = body["type"].as_str().unwrap();
    code.trim_start_matches("/problems/").to_owned()
}

/// The kernel's word gives a caller on the socket alone and with no credential beside it, as `uid:N`
/// with no role of an admin. Breaks, one at a time: the door is not asked; a credential is passed
/// over; the caller is an admin.
#[test]
fn the_word_of_the_kernel_gives_a_caller_on_the_socket_alone() {
    let none = HeaderMap::new();
    let with = |name: &'static str, value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(name, value.parse().unwrap());
        headers
    };
    let local = |uid| Some(Local { uid, pid: None });
    for uid in [0, 998] {
        let caller = override_caller(Some(Door::Socket), local(uid), &none).unwrap();
        assert_eq!(caller.id, format!("uid:{uid}"));
        assert!(!caller.administers());
    }
    let refused = [
        (Some(Door::Socket), None, none.clone()),
        (Some(Door::Api), local(0), none.clone()),
        (Some(Door::Console), local(0), none.clone()),
        (None, local(0), none),
        (
            Some(Door::Socket),
            local(0),
            with("authorization", "Bearer a.b"),
        ),
        (
            Some(Door::Socket),
            local(0),
            with("authorization", "nothing"),
        ),
        (
            Some(Door::Socket),
            local(0),
            with("cookie", "tadoru_session=a.b"),
        ),
    ];
    for (door, local, headers) in refused {
        let caller = override_caller(door, local, &headers);
        assert!(caller.is_none(), "{door:?} {local:?} {headers:?}");
    }
}

/// With no guard, each handler takes root and the user of the server on the socket, and no other local
/// user, no operator beside the word, and no word at a door of the network. Breaks, one at a time: a
/// handler asks for the role of an operator; it passes over the credential; it takes no word.
#[tokio::test]
async fn each_handler_holds_the_rule_on_its_own() {
    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let (_other, admins, _manager, admin) = crate::testing::served_as(Role::Admin);
    let operator = Some(operator.as_str());
    for (path, body) in both() {
        let passed = |status| !matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
        let socket = unguarded_at(state.clone(), Door::Socket);
        for uid in [0, 998] {
            let (status, _, text) = call(&socket, asks(path, &body, None, Some(uid))).await;
            assert!(passed(status), "{path} {uid} {status}: {text}");
        }
        let (status, _, text) = call(&socket, asks(path, &body, None, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {text}");
        let (status, _, text) = call(&socket, asks(path, &body, operator, Some(0))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {text}");
        for door in [Door::Api, Door::Console] {
            let tcp = unguarded_at(state.clone(), door);
            let (status, _, text) = call(&tcp, asks(path, &body, None, Some(0))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {door:?}: {text}");
        }
        let tcp = unguarded_at(admins.clone(), Door::Api);
        let (status, _, text) = call(&tcp, asks(path, &body, Some(&admin), None)).await;
        assert!(passed(status), "{path} {status}: {text}");
    }
}

/// The body is judged before the `ask` is used: a wrong confirmation and a text that is no name are
/// 400, a way or a field of nobody is 422, and an `ask` that nobody gave is `signing-changed`. Breaks: the
/// confirmation is not compared; it is compared as text.
#[tokio::test]
async fn a_body_that_says_no_way_does_nothing() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state, Door::Socket);
    let whole = &both()[1].1;
    let but = |field: &str, value: &str| {
        let mut body = whole.clone();
        body[field] = json!(value);
        body
    };
    for body in [
        but("confirm", "b.test"),
        but("confirm", ""),
        but("apex", "a..test"),
    ] {
        let (status, _, text) = call(&router, asks(PATH, &body, None, Some(0))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
    }
    for body in [but("action", "resume"), but("other", "1")] {
        let (status, _, text) = call(&router, asks(PATH, &body, None, Some(0))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {text}");
    }
    for body in [
        whole.clone(),
        but("ask", "x"),
        but("ask", ""),
        but("action", "leave"),
        but("action", "delete"),
    ] {
        let (status, _, text) = call(&router, asks(PATH, &body, None, Some(0))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {text}");
        assert_eq!(code(&text), "signing-changed", "{body}");
    }
}

/// An override with an unknown end has a kind of its own, so a client does not send it again as one that
/// runs. Break: it is `not-settled`.
#[test]
fn an_unknown_end_is_no_change_that_runs() {
    let command = config::CommandId::new("api:override:one").unwrap();
    let unknown = refusal(&OverrideError::NotKnown(command));
    let open = refusal(&OverrideError::NotSettled(String::from("the override one")));
    let kinds = [unknown, open].map(|problem| {
        let text = serde_json::to_value(&problem).unwrap();
        (text["type"].clone(), text["status"].clone())
    });
    let kind = |word: &str| (json!(format!("/problems/{word}")), json!(409));
    assert_eq!(kinds, [kind("signing-unknown"), kind("not-settled")]);
}

/// An account at its bound of a day gets the refusal of a way, with the time from which the next choice is
/// possible. Break: it is an error of the server.
#[test]
fn an_account_at_its_bound_hears_when_the_next_choice_is_possible() {
    let apex = Name::from_text("example.test").unwrap();
    let next = tadoru_core::UnixSeconds::new(1_700_000_000);
    let told = refusal(&OverrideError::TooMany { apex, next });
    assert_eq!(
        (told.status, &*told.kind),
        (409, "/problems/signing-refused")
    );
    for part in ["example.test", "200", "2023-11-14"] {
        assert!(told.detail.contains(part), "{told:?}");
    }
}

/// Only where the ledger does not say how the override stands can it be carried out. A read that failed before the
/// first write is a refusal, and a row that the ledger did not take is a fault of the store.
/// Break: each of them is a refusal.
#[test]
fn an_outcome_that_nobody_knows_is_no_refusal() {
    let why = || String::from("disk I/O error");
    let kinds = [
        OverrideError::OutcomeUnread(why()),
        OverrideError::NotRecorded(why()),
        OverrideError::Unknown(why()),
        OverrideError::Refused(why()),
    ]
    .map(|error| {
        let text = serde_json::to_value(refusal(&error)).unwrap();
        let detail = text["detail"].as_str().unwrap();
        assert!(detail.contains("disk I/O error"), "{detail}");
        assert_eq!(
            detail.contains("The change can stand. Send POST /api/zone-signing/override/check"),
            matches!(error, OverrideError::OutcomeUnread(_)),
            "{detail}"
        );
        (text["type"].clone(), text["status"].clone())
    });
    let kind = |word: &str, status: u16| (json!(format!("/problems/{word}")), json!(status));
    assert_eq!(
        kinds,
        [
            kind("outcome-unread", 500),
            kind("storage", 500),
            kind("signing-refused", 409),
            kind("signing-refused", 409),
        ]
    );
}

/// The answer of an override that takes too long names its command and says that the same request can go
/// again. Break: it says that a request with no key is a command of its own.
#[tokio::test]
async fn an_answer_that_comes_late_names_the_command() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let command = config::CommandId::new("api:override:one").unwrap();
    let named = Some((&command, crate::zone_freeze::SentAgain::AsItWas));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
    let (ends, end) = std::sync::mpsc::channel::<()>();
    let work = move |_: &config::ConfigManager| end.recv().is_ok();
    let late = crate::zone_freeze::run_as(&state, deadline, named, work).await;
    ends.send(()).unwrap();
    let late = late.unwrap_err();
    assert_eq!(late.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = axum::body::to_bytes(late.into_body(), 1 << 16)
        .await
        .unwrap();
    let text = String::from_utf8(text.to_vec()).unwrap();
    assert_eq!(code(&text), "still-writing");
    assert!(
        text.contains("It runs as command api:override:one"),
        "{text}"
    );
    assert!(text.contains("Send the same request again"), "{text}");
}

/// A request whose time is over starts no write, so it can say that nothing changed. A write that
/// started goes on, and its request says `still-writing`. Break: the work is spawned before the look
/// at the deadline.
#[tokio::test]
async fn a_request_whose_time_is_over_starts_no_write() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&started);
    let work = move |_: &config::ConfigManager| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    };
    let deadline = tokio::time::Instant::now();
    let late = crate::zone_freeze::run_as(&state, deadline, None, work).await;
    assert_eq!(late.unwrap_err().status(), StatusCode::SERVICE_UNAVAILABLE);
    let all = u32::try_from(crate::WRITING_AT_ONCE).unwrap();
    let places = state.writing.try_acquire_many(all);
    assert!(places.is_ok(), "no work holds a place");
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
}

/// A closed way shows why and gives no `ask`, and each open one keeps its own.
/// Break: the end of a signing or the deletion of a zone shows as closed.
#[test]
fn each_way_shows_as_the_preview_has_it() {
    let ask = AskId::from_text(ASK).unwrap();
    let open = || OfferedWay::Open {
        ask,
        words: String::from("the risk"),
    };
    let closed = OfferedWay::Closed {
        reason: String::from("why"),
    };
    let shown = OverrideShown::of(Preview {
        apex: Name::from_text("a.test").unwrap(),
        ways: vec![
            (OverrideWay::Serve, closed),
            (OverrideWay::Leave, open()),
            (OverrideWay::Delete, open()),
        ],
        lines: vec![String::from("the name is held")],
    });
    assert_eq!(
        serde_json::to_value(shown).unwrap(),
        json!({
            "apex": "a.test.",
            "lines": ["the name is held"],
            "ways": [
                {"action": "serve", "reason": "why"},
                {"action": "leave", "ask": ASK, "words": "the risk"},
                {"action": "delete", "ask": ASK, "words": "the risk"},
            ],
        })
    );
}

/// A key of the request names the command, and without one the `ask` does, so a request sent again
/// is the same command. Break: a request with no key gets a new id each time.
#[test]
fn a_request_sent_again_is_the_same_command() {
    let local = Local { uid: 0, pid: None };
    let caller = auth::Caller::local(local);
    let apex = Name::from_text("a.test").unwrap();
    let ask = AskId::from_text(ASK).unwrap();
    let of = |headers: &HeaderMap| {
        let asked = (OverrideAction::Serve, &apex, &ask);
        command_of(headers, &caller, asked).unwrap().to_string()
    };
    let bare = HeaderMap::new();
    assert_eq!(of(&bare), format!("api:override:{ASK}"));
    let mut keyed = HeaderMap::new();
    keyed.insert("idempotency-key", "one".parse().unwrap());
    assert_eq!(of(&keyed), of(&keyed));
    assert_ne!(of(&keyed), of(&bare));
}
