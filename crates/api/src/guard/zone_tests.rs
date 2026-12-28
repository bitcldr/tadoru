//! What a caller with a right on one zone gets from each route of one zone, through the router: the own
//! zone, a hidden one and one that is not there.

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use state::{Grants, Holder, RightsSet};
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Role, hash_token};
use tower::ServiceExt as _;

use super::*;
use crate::ApiState;

/// A server with four zones, a `limited` account with `grants`, and its token.
struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    manager: std::sync::Arc<config::ConfigManager>,
    router: axum::Router,
    token: String,
    /// The identifier of the account.
    id: String,
}

fn served(grants: &Grants) -> Served {
    let (dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
    let (token, id) = limited_with(&state, grants);
    Served {
        _dir: dir,
        router: crate::testing::router(state.clone(), Door::Api),
        state,
        manager,
        token,
        id,
    }
}

/// A token of a new `limited` account with `grants`, and the identifier of the account.
pub(crate) fn limited_with(state: &ApiState, grants: &Grants) -> (String, String) {
    token_of(state, Role::Limited, grants)
}

/// A token of a new account with `role` and `grants`, and the identifier of the account.
pub(super) fn token_of(state: &ApiState, role: Role, grants: &Grants) -> (String, String) {
    let by = tadoru_core::Acting::cli("test", "test");
    let now = UnixSeconds::new(100);
    let (presented, _) = tadoru_core::Presented::generate();
    let made = state
        .auth
        .create_account(
            &presented.id,
            role,
            None,
            None,
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap()
        .unwrap();
    let set = state
        .auth
        .set_own_rights(
            Holder::Account(&made.id),
            grants,
            &Grants::default(),
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap();
    assert!(matches!(set, RightsSet::Applied { .. }), "{set:?}");
    (new_token(state, &made.id, None), made.id)
}

/// A new API token of `account`, which ends at `ends`.
pub(crate) fn new_token(state: &ApiState, account: &str, ends: Option<UnixSeconds>) -> String {
    let (presented, whole) = tadoru_core::Presented::generate();
    let row = state::Token {
        id: presented.id.clone(),
        verifier: hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account.to_owned()),
        created_at: UnixSeconds::new(100),
        expires_at: ends,
        spent_at: None,
    };
    let by = tadoru_core::Acting::cli("test", "test");
    state.auth.put_token(&row, &by, row.created_at).unwrap();
    whole.expose().to_string()
}

/// The headers of a new session of the account of the test server: its cookie and its forgery token.
#[cfg(debug_assertions)]
pub(crate) fn tester_session(state: &ApiState) -> [(&'static str, String); 2] {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now),
        expires_at: UnixSeconds::new(now + 600),
    };
    let started = state.auth.start_session(&row, &tester.mark, None).unwrap();
    assert!(started.is_done());
    [
        ("cookie", format!("tadoru_session={}", whole.expose())),
        ("x-csrf-token", String::from("the-forgery-token")),
    ]
}

/// The answer of `router` to the holder of `token`.
pub(crate) async fn send(
    router: &axum::Router,
    token: &str,
    (method, path): (&Method, &str),
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::from(body.to_owned())).unwrap();
    let answer = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (answer.status(), answer.headers().clone());
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

pub(crate) fn on(zone: &str, level: Level) -> Grants {
    let apex = dns_proto::Name::from_text(zone).unwrap();
    Grants::new([], [(apex, level)]).unwrap()
}

impl Served {
    async fn send(
        &self,
        method: &Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        send(&self.router, &self.token, (method, path), headers, body).await
    }

    fn rows(&self) -> usize {
        self.manager.audit(UnixSeconds::new(0), 1000).unwrap().len()
    }
}

/// Give the primary `id` with the apex `apex` another name, as an operator does.
fn rename(manager: &config::ConfigManager, id: &str, apex: &str, more: &str) {
    let file = |name: &str, content: String| config::Payload::ReplaceFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content,
    };
    let change = config::Command {
        id: config::CommandId::new("move").unwrap(),
        origin: config::ChangeOrigin::Api {
            user: String::from("op"),
        },
        authority: config::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(vec![
            file(
                "zone.toml",
                format!("name = \"moved-{apex}\"\nkind = \"primary\"\n{more}"),
            ),
            file(
                "records.zone",
                String::from(
                    "$TTL 300\n@ IN SOA ns admin ( 12 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.0.2.1\n",
                ),
            ),
        ]),
    };
    manager.submit(change, UnixSeconds::new(400)).unwrap();
}

/// The routes that name one zone, from the table, so a new one cannot be forgotten.
fn routes_of_one_zone() -> impl Iterator<Item = &'static Route> {
    ROUTES
        .iter()
        // A route of the socket alone takes no right: it has tests of its own.
        .filter(|route| route.path.starts_with("/api/zones/{id}") && !route.socket_alone)
}

/// Hold each route of one zone to one answer for each of `hidden` and for an id of the same length that is
/// not there: the status, the headers and the body, with and without a key, a tag and a body that reads.
pub(super) async fn walk_hidden(router: &axum::Router, token: &str, hidden: &[&str]) {
    let json = ("content-type", "application/json");
    let heads: [&[(&str, &str)]; 3] = [
        &[json],
        &[json, ("idempotency-key", "k1")],
        &[json, ("if-match", "\"1.00\"")],
    ];
    for route in routes_of_one_zone() {
        for headers in heads {
            for body in ["", "{}", "not json"] {
                if route.body == 0 && !body.is_empty() {
                    continue;
                }
                for id in hidden {
                    let absent = "x".repeat(id.len());
                    let ask = async |id: &str| {
                        let path = route.path.replace("{id}", id);
                        let ask = (&route.method, path.as_str());
                        let (status, mut heads, body) =
                            send(router, token, ask, headers, body).await;
                        heads.remove("date");
                        (status, heads, body.replace(id, "ID"))
                    };
                    let (got, wanted) = (ask(id).await, ask(&absent).await);
                    let what = format!("{} {} {id}: {}", route.method, route.path, got.2);
                    assert_eq!(wanted.0, StatusCode::NOT_FOUND, "{what}");
                    assert_eq!(got, wanted, "{what}");
                }
            }
        }
    }
}

/// For each route of one zone, a hidden zone answers as one that is not there, and nothing is recorded:
/// a zone that is static, frozen or off, and a zone of the server itself. Break: look at anything of the
/// zone before the question, or say `403` for a hidden one.
#[tokio::test]
async fn a_hidden_zone_is_a_zone_that_is_not_there() {
    let served = served(&on("dynamic.test", Level::Delete));
    let before = served.rows();
    let hidden = ["static-zone", "frozen-zone", "off-zone", "localhost"];
    walk_hidden(&served.router, &served.token, &hidden).await;
    assert_eq!(served.rows(), before);
}

/// The own zone: each level covers its routes and those of the levels below it, and no other. What is
/// missing is named, because the caller sees the zone. Its settings take the right on the section at each
/// level. Break: let a level cover the one above it, or let the right on a zone change its settings.
#[tokio::test]
async fn a_right_on_a_zone_covers_its_level() {
    for level in [Level::View, Level::Modify, Level::Delete] {
        let served = served(&on("static.test", level));
        for route in routes_of_one_zone() {
            // The deletion last, on a server of its own below.
            if route.method == Method::DELETE && level == Level::Delete {
                continue;
            }
            let path = route.path.replace("{id}", "static-zone");
            let (status, _, body) = served.send(&route.method, &path, &[], "").await;
            let what = format!("{level:?} {} {}: {status} {body}", route.method, route.path);
            let covered = match route.needs {
                Needs::Zone(asked) => asked <= level,
                Needs::OfZone(_) => false,
                other => panic!("{other:?}: {what}"),
            };
            if covered {
                assert_ne!(status, StatusCode::FORBIDDEN, "{what}");
                assert_ne!(status, StatusCode::NOT_FOUND, "{what}");
                continue;
            }
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}");
            assert!(body.contains("/problems/not-permitted"), "{what}");
        }
    }
}

/// A person with `modify` on one zone changes its records and reads them, makes no zone, and does not
/// change its settings. With `delete`, the zone goes, and then it is not there for them either.
#[tokio::test]
async fn a_right_on_a_zone_works() {
    let one = served(&on("static.test", Level::Modify));
    let json = [
        ("content-type", "application/json"),
        ("idempotency-key", "k1"),
    ];
    let add = r#"{"add": ["new.static.test. 300 IN A 192.0.2.44"]}"#;
    let path = "/api/zones/static-zone/records";
    let (status, _, body) = one.send(&Method::POST, path, &json, add).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = one.send(&Method::GET, path, &[], "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("192.0.2.44"), "{body}");

    let new = r#"{"id": "new-zone", "name": "new.test", "kind": "primary"}"#;
    let (status, _, body) = one.send(&Method::POST, "/api/zones", &json, new).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // An import that makes a zone is refused alike at a free id and at a hidden one.
    let mut answers = Vec::new();
    for id in ["new-zone", "frozen-zone", "static-zone"] {
        let path = format!("/api/zones/{id}/import?name=new.test");
        let sent = one.send(&Method::PUT, &path, &[("content-type", "text/dns")], "x");
        let (status, _, body) = sent.await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id} {body}");
        answers.push(body);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");

    let other = served(&on("static.test", Level::Delete));
    let path = "/api/zones/static-zone";
    let (status, _, body) = other.send(&Method::DELETE, path, &json, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = other.send(&Method::DELETE, path, &json, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// The list holds the zones that the caller can view, and each row as every other caller reads it. With
/// `view` on the section it holds all of them, and with no right it is refused. Break: list every zone,
/// or refuse a caller with one zone.
#[tokio::test]
async fn the_list_holds_the_zones_of_the_caller() {
    let ids = |body: &str| -> Vec<String> {
        let rows: Vec<serde_json::Value> = serde_json::from_str(body).unwrap();
        rows.iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let list = async |served: &Served| served.send(&Method::GET, "/api/zones", &[], "").await;
    let one = served(&on("frozen.test", Level::View));
    let (status, _, body) = list(&one).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ids(&body), ["frozen-zone"]);
    let every = served(&Grants::new([(Section::Zones, Level::View)], []).unwrap());
    let (_, _, all) = list(&every).await;
    assert_eq!(ids(&all).len(), 4, "{all}");
    let row = |body: &str| {
        let rows: Vec<serde_json::Value> = serde_json::from_str(body).unwrap();
        rows.into_iter().find(|row| row["id"] == "frozen-zone")
    };
    assert_eq!(row(&body), row(&all));
    let gone = served(&on("gone.test", Level::View));
    let (status, _, body) = list(&gone).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "[]"));
    let none = served(&Grants::default());
    let (status, _, body) = list(&none).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// A right that goes while the body arrives, after the guard let the request in: the handler asks for the
/// zone again, and the zone is not there any more for this caller. Nothing is recorded. Break: leave the
/// question to the guard.
#[tokio::test]
async fn a_right_on_a_zone_that_goes_behind_the_guard_counts() {
    struct Late(Option<Box<dyn FnOnce() + Send>>);
    impl hyper::body::Body for Late {
        type Data = hyper::body::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.take().map(|run| {
                run();
                let text = hyper::body::Bytes::from_static(b"x");
                Ok(hyper::body::Frame::data(text))
            }))
        }
    }
    for path in ["static-zone/import", "static-zone/records"] {
        let held = on("static.test", Level::Modify);
        let served = served(&held);
        let before = served.rows();
        let (state, id) = (served.state.clone(), served.id.clone());
        let body = Body::new(Late(Some(Box::new(move || {
            let by = tadoru_core::Acting::cli("test", "test");
            let holder = Holder::Account(&id);
            let now = UnixSeconds::new(101);
            let set = state
                .auth
                .set_own_rights(
                    holder,
                    &Grants::default(),
                    &held,
                    state::Vouch::Host,
                    &by,
                    now,
                )
                .unwrap();
            assert!(matches!(set, RightsSet::Applied { .. }), "{set:?}");
            // Another right, so the need of the row still passes and the zone decides.
            let other = on("frozen.test", Level::Modify);
            let set = state
                .auth
                .set_own_rights(
                    holder,
                    &other,
                    &Grants::default(),
                    state::Vouch::Host,
                    &by,
                    now,
                )
                .unwrap();
            assert!(matches!(set, RightsSet::Applied { .. }), "{set:?}");
        }))));
        let method = match path.ends_with("import") {
            true => "PUT",
            false => "POST",
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/zones/{path}"))
            .header("authorization", format!("Bearer {}", served.token))
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        let answer = served.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(served.rows(), before, "{path}");
    }
}

/// The guard asks for the zone before it reads the body, so a caller cannot hold the one place of the
/// large bodies with a zone that is not theirs. Break: leave the question to the handler.
#[tokio::test]
async fn a_hidden_zone_takes_no_place_of_the_bodies() {
    struct Never;
    impl hyper::body::Body for Never {
        type Data = hyper::body::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            panic!("the body was read")
        }
    }
    let served = served(&on("dynamic.test", Level::Modify));
    for id in ["static-zone", "no-zone"] {
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/zones/{id}/import"))
            .header("authorization", format!("Bearer {}", served.token))
            .body(Body::new(Never))
            .unwrap();
        let answer = served.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    }
    assert!(served.state.bodies.large.try_acquire().is_ok());
}

/// A path that spells the id with an octet in percent form names the same zone, for an operator as ever,
/// and for a caller of one zone. Break: read the id of the guard from the path as it is written.
#[tokio::test]
async fn an_encoded_id_is_the_id() {
    let one = served(&on("static.test", Level::View));
    let every = Grants::new([(Section::Zones, Level::Delete)], []).unwrap();
    let (every, _) = limited_with(&one.state, &every);
    for (token, id, wanted) in [
        (&every, "static%2Dzone", StatusCode::OK),
        (&every, "frozen%2dzone", StatusCode::OK),
        (&one.token, "static%2Dzone", StatusCode::OK),
        (&one.token, "frozen%2Dzone", StatusCode::NOT_FOUND),
        (&one.token, "Bad_Id", StatusCode::BAD_REQUEST),
        (&every, "Bad_Id", StatusCode::BAD_REQUEST),
    ] {
        let path = format!("/api/zones/{id}");
        let ask = (&Method::GET, path.as_str());
        let (status, _, body) = send(&one.router, token, ask, &[], "").await;
        assert_eq!(status, wanted, "{id} {body}");
    }
}

/// The zone gets another name while a change of it runs. The caller has a right on the old name alone, so
/// the answer is that of a zone that is not there, with a key and without, and nothing of the change is
/// recorded. Break: ask once for the whole request, or say `403`.
#[tokio::test]
async fn a_zone_that_moves_during_a_change_is_not_there() {
    for key in [None, Some("k1")] {
        let served = served(&on("static.test", Level::Delete));
        let before = served.rows();
        let manager = std::sync::Arc::clone(&served.manager);
        let rename = move || rename(&manager, "static-zone", "static.test", "");
        crate::zone_consumer::BEFORE_THE_DELETE.with(|steps| {
            steps.borrow_mut().push(Box::new(rename));
        });
        let mut headers = Vec::new();
        headers.extend(key.map(|key| ("idempotency-key", key)));
        let ask = async |id: &str| {
            let path = format!("/api/zones/{id}");
            let answer = served.send(&Method::DELETE, &path, &headers, "").await;
            (answer.0, answer.2.replace(id, "ID"))
        };
        let got = ask("static-zone").await;
        assert_eq!(got, ask("xxxxxxxxxxx").await, "{key:?}");
        assert_eq!(got.0, StatusCode::NOT_FOUND, "{key:?}");
        // The rename alone.
        assert_eq!(served.rows(), before + 1, "{key:?}");
    }
}

/// The same for an import, which looks at the zone after it read its text. The text holds an absolute
/// name below the old name, which does not read below the new one, and that refusal must not go out.
/// Break: ask once.
#[tokio::test]
async fn a_zone_that_moves_during_an_import_is_not_there() {
    for key in [None, Some("k1")] {
        let served = served(&on("off.test", Level::Modify));
        // The text that the zone holds already, so that an import with no key goes round again where the
        // revision moved.
        let text = "$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n\
                    www.off.test. IN A 192.0.2.5\n";
        let held = config::Command {
            id: config::CommandId::new("held").unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/off-zone/records.zone"),
                content: String::from(text),
            },
        };
        served.manager.submit(held, UnixSeconds::new(350)).unwrap();
        let before = served.rows();
        let pause = std::sync::Arc::new(crate::zone_import::Pause {
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        crate::zone_import::PAUSES
            .lock()
            .unwrap()
            .push((String::from("off-zone"), std::sync::Arc::clone(&pause)));
        let mut headers = vec![("content-type", "text/dns")];
        headers.extend(key.map(|key| ("idempotency-key", key)));
        let rename = async {
            // The import holds its view, so it goes round again and reads the next one.
            pause.reached.notified().await;
            rename(&served.manager, "off-zone", "off.test", "enabled = false\n");
            pause.resume.notify_one();
        };
        let path = "/api/zones/off-zone/import";
        let sent = served.send(&Method::PUT, path, &headers, text);
        let (got, ()) = tokio::join!(sent, rename);
        let path = "/api/zones/xxxxxxxx/import";
        let absent = served.send(&Method::PUT, path, &headers, text).await;
        let got = (got.0, got.2.replace("off-zone", "ID"));
        assert_eq!(
            got,
            (absent.0, absent.2.replace("xxxxxxxx", "ID")),
            "{key:?}"
        );
        assert_eq!(got.0, StatusCode::NOT_FOUND, "{key:?}");
        assert_eq!(served.rows(), before + 1, "{key:?}");
    }
}

/// A read answers from the view that the caller was asked for: after the zone got another name, the view
/// that a read takes holds a hidden zone. Break: take the view with no question.
#[tokio::test]
async fn a_read_takes_the_view_of_the_question() {
    let served = served(&on("static.test", Level::View));
    let mut headers = HeaderMap::new();
    let bearer = format!("Bearer {}", served.token).parse().unwrap();
    headers.insert("authorization", bearer);
    let now = crate::routes::now_seconds;
    let caller = crate::auth::reader(
        &served.state,
        &headers,
        Client(None, None, false),
        Needs::Own,
        now,
    )
    .await
    .unwrap();
    let id = zone::ZoneId::new("static-zone").unwrap();
    assert!(crate::zones::seen_by(&served.state, &caller, &id).is_ok());
    rename(&served.manager, "static-zone", "static.test", "");
    let refused = crate::zones::seen_by(&served.state, &caller, &id)
        .err()
        .unwrap();
    assert_eq!(refused.status, 404);
}
