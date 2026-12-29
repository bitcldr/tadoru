//! A second factor that the server asks for: which rows a session with none still opens, what each other one says,
//! and that each request is judged by the setting, the rights and the factor of its moment.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;

use axum::http::Method;
use settings::sign_in::SecondFactor;
use tadoru_core::rights::Rights;

use super::*;
use crate::auth::Proven;
use crate::guard::{Client, Needs};

const TO_ENROLL: (StatusCode, &str) = (StatusCode::FORBIDDEN, "enrollment-needed");
const UNREAD: (StatusCode, &str) = (StatusCode::INTERNAL_SERVER_ERROR, "storage");
const ALL: SecondFactor = SecondFactor::All;

/// The server asks for a second factor as `rule` says, from now on.
fn rules(state: &crate::ApiState, rule: SecondFactor) {
    let snapshot = (*state.live.snapshot()).clone();
    let file = snapshot.sign_in.clone().with_second_factor(rule);
    state.live.publish(snapshot.with_sign_in(file));
}

/// A tester with no factor on a server with `rule`, and one of the sessions that were open before it.
fn asked_for(rule: SecondFactor) -> (Coded, Person) {
    let mut of = enrolling();
    let person = of.person();
    rules(&of.state, rule);
    (of, person)
}

/// A factor of `account`, which is on or waits for its first code. The sessions stay.
fn puts(of: &Coded, account: &str, is_on: bool) {
    use crate::routes::proof::tests::second_factor::factor_of;
    factor_of(&of.state.auth, account, of.seal_key(), is_on);
}

/// A group with `role` that holds `account`.
fn joins(of: &Coded, name: &str, role: tadoru_core::Role, account: &str) -> String {
    let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(200));
    let host = state::Vouch::Host;
    let made = of
        .state
        .auth
        .create_account_group(name, role, host, &by, now)
        .unwrap();
    let state::GroupMade::Applied(group) = made else {
        panic!("{made:?}");
    };
    let added = of
        .state
        .auth
        .add_group_member(&group.id, account, host, &by, now)
        .unwrap();
    assert!(matches!(added, state::MemberAdded::Applied), "{added:?}");
    group.id
}

fn is_one(answer: &(StatusCode, String), one: (StatusCode, &str)) -> bool {
    is(answer, one.0, one.1)
}

/// `builder` of the socket, as a session of a door of the network.
fn on_tcp(mut builder: Builder) -> Builder {
    let headers = builder.headers_mut().unwrap();
    let cookie = format!("__Host-{}", headers["cookie"].to_str().unwrap());
    headers.insert("cookie", cookie.parse().unwrap());
    builder
}

fn failed_tries(of: &Coded) -> u32 {
    let tries = of.state.attempts.count_all();
    tries.values().map(|(failures, _)| failures).sum()
}

/// A body of parts, where something can happen before one of them. It says whether the server asked for one.
struct Parts {
    parts: VecDeque<(Box<dyn FnOnce() + Send>, String)>,
    read: Arc<AtomicBool>,
}

impl hyper::body::Body for Parts {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.read.store(true, SeqCst);
        std::task::Poll::Ready(self.parts.pop_front().map(|(before, part)| {
            before();
            Ok(hyper::body::Frame::data(part.into()))
        }))
    }
}

/// The rows that a session with no factor can use, by hand. Such a session has no right, so a row that needs one is
/// closed by that too, and a row of the own account is not. Break: one more row, or one less.
#[test]
fn four_rows_serve_a_session_that_has_to_enroll() {
    let open: Vec<_> = crate::guard::ROUTES
        .iter()
        .filter(|route| route.enrolls)
        .map(|route| (route.method.clone(), route.path, route.needs))
        .collect();
    assert_eq!(
        open,
        [
            (Method::GET, "/api/session", Needs::Own),
            (Method::DELETE, "/api/session", Needs::Own),
            (Method::POST, "/api/accounts/{account}/totp", Needs::Own),
            (Method::PUT, "/api/accounts/{account}/totp", Needs::Own),
        ]
    );
}

/// The document says on each closed row that such a session gets a 403, and on no other row. Each row that asks for a
/// caller, the open ones for such a session too, says that a factor can be unread. Break: leave the read of
/// one's own things with no 403.
#[test]
fn the_document_says_which_rows_are_closed() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    for route in crate::guard::ROUTES {
        let method = route.method.as_str().to_ascii_lowercase();
        let answers = &document["paths"][route.path][&method]["responses"];
        assert!(answers.is_object(), "{method} {}", route.path);
        let refused = answers["403"]["description"].as_str().unwrap_or_default();
        let closed = route.needs != Needs::Open && !route.enrolls;
        assert_eq!(
            refused.matches(TO_ENROLL.1).count(),
            usize::from(closed),
            "{method} {}: {refused}",
            route.path
        );
        let unread = answers["500"]["description"].as_str().unwrap_or_default();
        assert!(
            route.needs == Needs::Open || unread.contains("cannot read whether it has one"),
            "{method} {}: {unread}",
            route.path
        );
    }
}

/// Each other row that asks for a caller, at each door: one answer for a session that has to enroll, before one part of
/// the body is asked for, for a viewer under `all` and for one that a group makes an admin under `admins`. The same
/// request of a session of the same account with a factor never gets it.
/// Breaks, each alone: the guard does not ask, the guard asks after the right.
#[tokio::test]
async fn each_other_row_is_closed_until_the_factor_is_on() {
    let closed: Vec<_> = crate::guard::ROUTES
        .iter()
        .filter(|route| route.needs != Needs::Open && !route.enrolls)
        .collect();
    assert!(closed.len() > 80, "{}", closed.len());
    for (rule, admin) in [(ALL, false), (SecondFactor::Admins, true)] {
        let mut of = enrolling();
        // The task of these tests answers for the seal key alone, and the walk asks for more.
        of.state.node_secrets = None;
        let bob = of.before.bob.clone();
        if admin {
            joins(&of, "bosses", tadoru_core::Role::Admin, &bob);
        }
        rules(&of.state, rule);
        let ends = now_seconds() + 600;
        let session = || of.session_of(&bob, ends);
        let refused_as = session();
        let refused_as = Person(refused_as.headers_ref().unwrap().clone());
        // A session with no code starts while the factor is not on yet.
        let twin = || {
            puts(&of, &bob, false);
            let twin = session();
            puts(&of, &bob, true);
            twin
        };
        let mut answers = BTreeSet::new();
        for on in [false, true] {
            for door in [crate::Door::Socket, crate::Door::Api] {
                let router = crate::testing::router(of.state.clone(), door);
                for route in &closed {
                    if door == crate::Door::Api && route.socket_alone {
                        continue;
                    }
                    let asks = if on { twin() } else { refused_as.asks() };
                    let asks = match door {
                        crate::Door::Socket => asks,
                        _ => on_tcp(asks),
                    };
                    // The twin of an admin can delete an account, and not the own one.
                    let deletes =
                        route.method == Method::DELETE && route.path == "/api/accounts/{account}";
                    let account = if on && deletes { UNKNOWN } else { &bob };
                    let path = route
                        .path
                        .replace("{account}", account)
                        .replace("{group}", UNKNOWN)
                        .replace("{revision}", "1")
                        .replace("{token}", UNKNOWN)
                        .replace("{name}", "example")
                        .replace("{id}", "example");
                    let read = Arc::new(AtomicBool::new(false));
                    let body = Parts {
                        parts: VecDeque::new(),
                        read: Arc::clone(&read),
                    };
                    let request = asks
                        .method(route.method.clone())
                        .uri(path)
                        .header("content-type", "application/json")
                        .body(Body::new(body))
                        .unwrap();
                    let answer = call(&router, request).await;
                    let what = format!("{rule:?} {on} {door:?} {} {}", route.method, route.path);
                    if on {
                        assert!(!answer.1.contains(TO_ENROLL.1), "{what}: {answer:?}");
                        assert_ne!(answer.0, StatusCode::UNAUTHORIZED, "{what}: {answer:?}");
                    } else {
                        assert!(is_one(&answer, TO_ENROLL), "{what}: {answer:?}");
                        assert!(!read.load(SeqCst), "{what}");
                        answers.insert(answer.1);
                    }
                }
            }
        }
        assert_eq!(answers.len(), 1, "{answers:?}");
        for word in ["all", "admins", "sign-in", "viewer", "right"] {
            let said = answers
                .first()
                .unwrap()
                .split(|sign: char| !sign.is_ascii_alphanumeric() && sign != '-');
            assert!(
                said.into_iter().all(|one| one != word),
                "{word}: {answers:?}"
            );
        }
    }
}

/// A handler asks by itself, and with no guard in front of it a session that has to enroll gets nothing, also where the
/// handler is for one. Break: a request that no guard let in counts as one of the four rows.
#[tokio::test]
async fn a_handler_with_no_guard_refuses_too() {
    let (_of, person) = asked_for(ALL);
    let state = &_of.state;
    for enrolls in [false, true] {
        let client = Client(None, None, enrolls);
        let (headers, now) = (&person.0, now_seconds);
        let answers = [
            crate::auth::reader(state, headers, client, Needs::Own, now)
                .await
                .map(|_| ()),
            crate::auth::writer(state, headers, client, Needs::Own, now)
                .await
                .map(|_| ()),
            crate::auth::current_session(state, headers, client, now)
                .await
                .map(|_| ()),
            crate::auth::changing_session(state, headers, client, now)
                .await
                .map(|_| ()),
        ];
        for (at, answer) in answers.into_iter().enumerate() {
            match enrolls {
                true => assert!(answer.is_ok(), "{at} {answer:?}"),
                false => {
                    let problem = answer.unwrap_err();
                    assert_eq!(
                        (problem.status, problem.kind.as_str()),
                        (403, "/problems/enrollment-needed"),
                        "{at}"
                    );
                }
            }
        }
    }
    // The extractor of a request with no guard in front of it.
    let mut parts = Request::builder().body(()).unwrap().into_parts().0;
    parts.extensions.insert(crate::Door::Socket);
    let client =
        <Client as axum::extract::FromRequestParts<()>>::from_request_parts(&mut parts, &());
    assert_eq!(client.await.unwrap(), Client(None, None, false));
}

/// The way out, under the rule: the session reads itself, turns the factor on for the own account alone, and is whole
/// with its new cookie. Another session ends itself.
/// Breaks, each alone: one of the four rows is closed, the answer stays after the factor is on.
#[tokio::test]
async fn a_person_enrolls_and_is_whole() {
    let (mut of, person) = asked_for(ALL);
    let (leaving, bob) = (of.person(), of.before.bob.clone());
    let closed = of.ask(get_of(&person, "/api/tokens")).await;
    assert!(is_one(&closed, TO_ENROLL), "{closed:?}");
    let (status, session) = of.read(person.asks(), "/api/session").await;
    assert_eq!(
        (status, &session["must_enroll"]),
        (StatusCode::OK, &json!(true))
    );
    assert_eq!(session["csrf"], "the-forgery-token");
    let ends = with_body(leaving.asks(), "DELETE", "/api/session", "");
    assert_eq!(of.ask(ends).await.0, StatusCode::NO_CONTENT);
    let gone = of.ask(get_of(&leaving, "/api/session")).await;
    assert_eq!(gone.0, StatusCode::UNAUTHORIZED);

    let shown = of.waits(&person).await;
    let typed = first(&shown.id, &shown.code(0));
    for request in [
        of.begins(person.asks(), &bob, &body(PASSWORD, None)),
        of.confirms(person.asks(), &bob, &typed),
    ] {
        let answer = of.ask(request).await;
        assert!(
            is(&answer, StatusCode::FORBIDDEN, "forbidden"),
            "{answer:?}"
        );
    }
    let request = of.confirms(person.asks(), &of.tester, &typed);
    let answer = of.router.clone().oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let cookie = answer.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split_once(';').unwrap().0.parse().unwrap();
    let mut headers = person.0.clone();
    headers.insert("cookie", cookie);
    let new = Person(headers);
    let passed = of.ask(get_of(&new, "/api/tokens")).await;
    assert_eq!(passed.0, StatusCode::OK, "{passed:?}");
    let (_, session) = of.read(new.asks(), "/api/session").await;
    assert_eq!(session["must_enroll"], json!(false));
    assert_eq!(session["rights"]["admin"], json!(true));
    assert_eq!(session["recovery_codes_left"], json!(10));
}

fn get_of(person: &Person, path: &str) -> Request<Body> {
    person.asks().uri(path).body(Body::empty()).unwrap()
}

/// An open session follows the setting at its next request, both ways, with no new login. Break: the login keeps the
/// answer in the session.
#[tokio::test]
async fn an_open_session_follows_the_setting() {
    let (of, person) = asked_for(SecondFactor::Off);
    for rule in [
        SecondFactor::Off,
        ALL,
        SecondFactor::Off,
        SecondFactor::Admins,
        SecondFactor::Off,
    ] {
        rules(&of.state, rule);
        let answer = of.ask(get_of(&person, "/api/tokens")).await;
        match rule {
            SecondFactor::Off => assert_eq!(answer.0, StatusCode::OK, "{answer:?}"),
            SecondFactor::Admins | SecondFactor::All => {
                assert!(is_one(&answer, TO_ENROLL), "{rule:?} {answer:?}");
            }
        }
    }
}

/// The setting changes while the body of a new token arrives, after the guard let the request in: no token. The same
/// request with no change makes one. Breaks, each alone: the handler takes the word of the guard, the request of a
/// closed row says that it is open.
#[tokio::test]
async fn a_setting_that_comes_behind_the_guard_counts() {
    for comes in [false, true] {
        let (of, person) = asked_for(SecondFactor::Off);
        let tokens = of.state.auth.tokens().unwrap().len();
        let text = body(PASSWORD, None);
        let (one, two) = text.split_at(text.len() / 2);
        let state = of.state.clone();
        let change = move || {
            if comes {
                rules(&state, ALL);
            }
        };
        let read = Arc::new(AtomicBool::new(false));
        let parts: [(Box<dyn FnOnce() + Send>, String); 2] = [
            (Box::new(|| ()), one.to_owned()),
            (Box::new(change), two.to_owned()),
        ];
        let request = person
            .asks()
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::new(Parts {
                parts: parts.into(),
                read: Arc::clone(&read),
            }))
            .unwrap();
        let answer = of.ask(request).await;
        assert!(read.load(SeqCst));
        let made = of.state.auth.tokens().unwrap().len() - tokens;
        if comes {
            assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
            assert_eq!(made, 0);
        } else {
            assert_eq!((answer.0, made), (StatusCode::OK, 1), "{answer:?}");
        }
    }
}

/// Under `admins`, an account that a group makes an admin has to enroll from its next request on, and is free again once
/// it leaves the group. Break: the own role alone counts.
#[tokio::test]
async fn an_admin_by_a_group_is_asked() {
    let of = enrolling();
    let bob = of.before.bob.clone();
    let person = of.session_of(&bob, now_seconds() + 600);
    let person = Person(person.headers_ref().unwrap().clone());
    rules(&of.state, SecondFactor::Admins);
    let ask = || of.ask(get_of(&person, "/api/tokens"));
    assert_eq!(ask().await.0, StatusCode::OK);
    let group = joins(&of, "bosses", tadoru_core::Role::Admin, &bob);
    let answer = ask().await;
    assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
    let by = Acting::cli("test", "test");
    let now = UnixSeconds::new(300);
    let left = of
        .state
        .auth
        .remove_group_member(&group, &bob, state::Vouch::Host, &by, now);
    assert_eq!(left.unwrap(), Ok(true));
    assert_eq!(ask().await.0, StatusCode::OK);
}

/// An API token of an account with no factor reads what it reads with the setting off, and it still cannot enroll.
/// Break: the rule asks a token.
#[tokio::test]
async fn an_api_token_is_not_asked() {
    let (of, person) = asked_for(SecondFactor::Off);
    let mut seen = Vec::new();
    for rule in [SecondFactor::Off, ALL, SecondFactor::Admins] {
        rules(&of.state, rule);
        let mut answers = Vec::new();
        for route in crate::guard::ROUTES {
            if route.needs == Needs::Open || route.method != Method::GET || route.path.contains('{')
            {
                continue;
            }
            let request = signed().uri(route.path).body(Body::empty()).unwrap();
            let answer = of.ask(request).await;
            assert!(!answer.1.contains(TO_ENROLL.1), "{} {answer:?}", route.path);
            answers.push((route.path, answer.0));
        }
        seen.push(answers);
        let answer = of
            .ask(of.begins(signed(), &of.tester, &body(PASSWORD, None)))
            .await;
        assert!(
            is(&answer, StatusCode::FORBIDDEN, "proof-needed"),
            "{answer:?}"
        );
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0], seen[2]);
    let answer = of.ask(get_of(&person, "/api/tokens")).await;
    assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
}

/// A session of a login at a provider is whole under the rule, with its rights, and `GET /api/session` says so. That holds
/// for an account with no factor, and also where the table of the factors does not read. A session of the same account by
/// its password has to enroll. With the settings of the provider changed, the first session is no session.
/// Breaks, each alone: the rule asks the session of a provider, it leaves out each session, it asks after the factor.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_session_of_a_provider_is_not_asked() {
    use state::auth::testing::{count_outside, put_outside_identity, put_sign_in_state};
    use tadoru_core::login_provider::SignUp;
    let issuer = "https://login.home.example";
    for rule in [ALL, SecondFactor::Admins] {
        let (of, password) = asked_for(rule);
        let auth = &of.state.auth;
        let now = UnixSeconds::new(now_seconds());
        put_sign_in_state(auth, Some(issuer), Some([7; 16]), 30).unwrap();
        put_outside_identity(auth, "link", &of.tester, issuer, None).unwrap();
        count_outside(auth, true).unwrap();
        let login = state::OutsideLogin {
            mark: &[7; 16],
            before: auth.answers_before(),
            sign_up: SignUp::All,
            issuer,
            subject: "link",
            name: None,
            display: None,
            groups: &[],
        };
        let (presented, whole) = tadoru_core::Presented::generate();
        let session = state::NewSession {
            id: &presented.id,
            verifier: &tadoru_core::hash_token(&presented.secret),
            csrf: "the-forgery-token",
            created_at: now,
            expires_at: UnixSeconds::new(now.value() + 600),
        };
        let done = auth.finish_outside_login(&login, &session, None, &|| now);
        let Ok(state::OutsideLoggedIn::Done { session, .. }) = done else {
            panic!("the login did not start a session");
        };
        assert_eq!(session.account, of.tester);
        let provider = || {
            Request::builder()
                .header("cookie", format!("tadoru_session={}", whole.expose()))
                .header("x-csrf-token", "the-forgery-token")
        };
        let answer = of.ask(get_of(&password, "/api/accounts")).await;
        assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
        let (status, said) = of.read(provider(), "/api/session").await;
        assert_eq!(status, StatusCode::OK, "{said}");
        assert_eq!(said["must_enroll"], json!(false), "{said}");
        assert_eq!(said["rights"]["admin"], json!(true), "{said}");
        let (status, _) = of.read(provider(), "/api/accounts").await;
        assert_eq!(status, StatusCode::OK);

        let root = of._dir.path().join("state");
        state::auth::testing::break_table(&root, "second_factors").unwrap();
        let (status, _) = of.read(provider(), "/api/zones").await;
        assert_eq!(status, StatusCode::OK);
        let answer = of.ask(get_of(&password, "/api/zones")).await;
        assert!(is_one(&answer, UNREAD), "{answer:?}");

        put_sign_in_state(auth, Some(issuer), Some([8; 16]), 30).unwrap();
        let (status, _) = of.read(provider(), "/api/session").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// On the socket the word of the kernel passes under the rule, because it has no account. It does not stand in for a
/// session that arrives. Break: the word of the kernel counts where the session has to enroll.
#[tokio::test]
async fn the_word_of_the_kernel_does_not_stand_in() {
    let (of, person) = asked_for(ALL);
    let ask = |builder: Builder| {
        let mut request = builder.uri("/api/server").body(Body::empty()).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        of.ask(request)
    };
    assert_eq!(ask(Request::builder()).await.0, StatusCode::OK);
    let answer = ask(person.asks()).await;
    assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
}

/// The health says to an admin who has to enroll what it says to a stranger: that the server lives on a door of the
/// network, and the coarse report on the socket. A dead cookie is refused as before.
/// Breaks, each alone: each door takes the session as whole and with its rights.
#[tokio::test]
async fn the_health_says_what_a_stranger_reads() {
    let (of, person) = asked_for(SecondFactor::Off);
    of.wrong_yesterday(10);
    let tcp = crate::testing::router(of.state.clone(), crate::Door::Api);
    let health = |builder: Builder| builder.uri("/api/health").body(Body::empty()).unwrap();
    let socket = async || {
        let (status, health) = of.read(person.asks(), "/api/health").await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert!(health["revision"].is_number(), "{health}");
        health["guessed_codes"].clone()
    };
    assert!(socket().await.is_array());
    let whole = call(&tcp, health(on_tcp(person.asks()))).await;
    assert!(whole.1.contains("guessed_codes"), "{whole:?}");

    rules(&of.state, ALL);
    assert_eq!(socket().await, Value::Null);
    let answer = call(&tcp, health(on_tcp(person.asks()))).await;
    assert_eq!(answer, (StatusCode::OK, String::from(r#"{"live":true}"#)));
    of.state.auth.forget_every_session().unwrap();
    let answer = call(&tcp, health(on_tcp(person.asks()))).await;
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{answer:?}");
}

/// With the table of the factors damaged, a session that the rule asks gets 500 on each row, those for the enrollment
/// too, and so does the health at each door, with the cookie left alone. Nothing changes for an API token, for an
/// account that the rule does not ask, and for each one with the setting off. The log names the table once a minute.
/// Breaks, each alone: an error counts as on, an error counts as off, the socket gives its coarse report.
#[tokio::test]
async fn a_factor_that_does_not_read_is_no_answer() {
    let (of, person) = asked_for(SecondFactor::Off);
    let bob = of.session_of(&of.before.bob, now_seconds() + 600);
    let bob = Person(bob.headers_ref().unwrap().clone());
    let root = of._dir.path().join("state");
    state::auth::testing::break_table(&root, "second_factors").unwrap();
    let tcp = crate::testing::router(of.state.clone(), crate::Door::Api);
    let (kept, _logging) = crate::testing::capture();
    let health = |builder: Builder| builder.uri("/api/health").body(Body::empty()).unwrap();
    for rule in [SecondFactor::Off, ALL, SecondFactor::Admins] {
        rules(&of.state, rule);
        let passes = [
            of.ask(signed().uri("/api/server").body(Body::empty()).unwrap())
                .await,
            of.ask(health(signed())).await,
            call(&tcp, health(signed())).await,
        ];
        for answer in passes {
            assert_eq!(answer.0, StatusCode::OK, "{rule:?} {answer:?}");
        }
        let answer = of.ask(get_of(&bob, "/api/server")).await;
        match rule {
            SecondFactor::All => assert!(is_one(&answer, UNREAD), "{answer:?}"),
            SecondFactor::Off | SecondFactor::Admins => {
                assert_eq!(answer.0, StatusCode::OK, "{rule:?} {answer:?}");
            }
        }
        let answers = [
            of.ask(get_of(&person, "/api/server")).await,
            of.ask(health(person.asks())).await,
            call(&tcp, health(on_tcp(person.asks()))).await,
        ];
        if rule == SecondFactor::Off {
            for answer in answers {
                assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
            }
            continue;
        }
        let enrolls = [
            of.ask(get_of(&person, "/api/session")).await,
            of.ask(with_body(person.asks(), "DELETE", "/api/session", ""))
                .await,
            of.ask(of.begins(person.asks(), &of.tester, &body(PASSWORD, None)))
                .await,
            of.ask(of.confirms(person.asks(), &of.tester, &first(UNKNOWN, "123456")))
                .await,
        ];
        for answer in answers.into_iter().chain(enrolls) {
            assert!(is_one(&answer, UNREAD), "{rule:?} {answer:?}");
            assert!(!answer.1.contains("second_factors"), "{answer:?}");
        }
        let request = health(on_tcp(person.asks()));
        let answer = tcp.clone().oneshot(request).await.unwrap();
        assert!(!answer.headers().contains_key("set-cookie"));
    }
    let text = kept.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("cannot read whether one is on"))
        .collect();
    // One for each of the two accounts.
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(line.contains("second_factors"), "{line}");
    }
    assert!(!text.contains("has to turn a second factor on"), "{text}");
    assert_eq!(failed_tries(&of), 0);
}

/// No session of an account with a factor is there that neither showed a code nor turned the factor on, so the rule needs
/// no mark in a session. Break: the enrollment leaves the other sessions.
#[tokio::test]
async fn a_session_with_a_factor_showed_a_code_or_enrolled() {
    let (mut of, person) = asked_for(ALL);
    let other = of.person();
    let shown = of.waits(&person).await;
    let request = of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0)));
    assert_eq!(of.ask(request).await.0, StatusCode::OK);
    let sessions = || {
        let now = UnixSeconds::new(now_seconds());
        let listed = of.state.auth.sessions(None, now).unwrap();
        listed.len()
    };
    assert_eq!(sessions(), 1);
    let answer = of.ask(get_of(&other, "/api/session")).await;
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
    let answer = of.ask(Coded::login(PASSWORD, None)).await;
    assert!(is(&answer, NEEDED.0, NEEDED.1), "{answer:?}");
    assert_eq!(sessions(), 1);
    let answer = of.ask(Coded::login(PASSWORD, Some(&shown.code(1)))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answer: Value = serde_json::from_str(&answer.1).unwrap();
    assert_eq!(answer["must_enroll"], json!(false));
    assert_eq!(sessions(), 2);
}

/// A person who takes the own factor away under the rule keeps the session, which has to enroll from its next request
/// on, and can. Break: a session keeps that it was whole.
#[tokio::test]
async fn the_own_removal_asks_for_a_new_factor() {
    let mut of = Coded::new();
    keys(&mut of, None);
    let person = of.person();
    rules(&of.state, ALL);
    let answer = of.ask(get_of(&person, "/api/tokens")).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let off = Route::Off.asks(
        person.asks(),
        &of.tester,
        &body(PASSWORD, Some(&recovery_text())),
    );
    let answer = of.ask(off).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answer = of.ask(get_of(&person, "/api/tokens")).await;
    assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
    let (_, session) = of.read(person.asks(), "/api/session").await;
    assert_eq!(session["must_enroll"], json!(true));
    of.waits(&person).await;
}

/// The login and the read of the session say the same: whether the account has to enroll, and then no right. The role is a
/// fact of the account and stays. Breaks, each alone: the login does not ask the rule, the login gives the rights of the
/// store, the session that has to enroll has the rights of the store.
#[tokio::test]
async fn the_login_and_the_session_say_who_has_to_enroll() {
    for (rule, admin, must) in [
        (SecondFactor::Off, true, false),
        (SecondFactor::Admins, true, true),
        (SecondFactor::Admins, false, false),
        (ALL, true, true),
        (ALL, false, true),
    ] {
        let (of, _) = asked_for(rule);
        let user = if admin { "tester" } else { "bob" };
        let login = json!({"user": user, "password": PASSWORD}).to_string();
        let request = with_body(Request::builder(), "POST", "/api/session", &login);
        let answer = of.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK, "{rule:?} {user}");
        let cookie = answer.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split_once(';').unwrap().0.to_owned();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
        let login: Value = serde_json::from_slice(&bytes.unwrap()).unwrap();
        let session = Request::builder().header("cookie", cookie);
        let (status, session) = of.read(session, "/api/session").await;
        assert_eq!(status, StatusCode::OK, "{session}");
        let role = if admin { "admin" } else { "viewer" };
        for said in [&login, &session] {
            assert_eq!(said["must_enroll"], json!(must), "{rule:?} {said}");
            assert_eq!(said["role"], role, "{rule:?} {said}");
            let none = json!({"admin": false, "sections": [], "zones": []});
            assert_eq!(said["rights"] == none, must, "{rule:?} {said}");
        }
        assert_eq!(login["rights"], session["rights"]);
    }
}

/// The read of a session that has to enroll reads the factor once, with the rights. So a factor that comes on during the
/// request never stands beside the word that it is missing. Break: the handler reads the factor in each case.
#[tokio::test]
async fn the_session_never_has_a_factor_and_misses_it() {
    let (of, person) = asked_for(ALL);
    let shown = of.waits(&person).await;
    let reads = &of.state.auth_reads;
    let before = reads.started.load(SeqCst);
    let (arrived, go) = reads.stop_at(before + 5);
    let mut asked = of.send(get_of(&person, "/api/session"));
    let mut fifth =
        tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(5)));
    let answer = tokio::select! {
        answer = &mut asked => answer.unwrap(),
        fifth = &mut fifth => {
            fifth.unwrap().unwrap();
            let request = of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0)));
            assert_eq!(of.ask(request).await.0, StatusCode::OK);
            go.send(()).unwrap();
            asked.await.unwrap()
        }
    };
    let session: Value = serde_json::from_str(&answer.1).unwrap();
    assert_eq!(session["must_enroll"], json!(true), "{session}");
    assert_eq!(session.get("second_factor_since"), None, "{session}");
    assert_eq!(session.get("recovery_codes_left"), None, "{session}");
}

/// Fifty refusals give one line, which names the account and nothing of the request, and no try fails.
/// Breaks, each alone: the line of a missing right, a refusal that counts as a failed try.
#[tokio::test]
async fn the_log_has_one_line_for_many_refusals() {
    let (of, person) = asked_for(ALL);
    let (kept, logging) = crate::testing::capture();
    for _ in 0..50 {
        let answer = of.ask(get_of(&person, "/api/zones?q=a-word")).await;
        assert!(is_one(&answer, TO_ENROLL), "{answer:?}");
    }
    drop(logging);
    let text = kept.text();
    let words = "the account has to turn a second factor on";
    assert_eq!(text.matches(words).count(), 1, "{text}");
    let line = text.lines().find(|line| line.contains(words)).unwrap();
    assert!(line.contains(&of.tester) && line.contains("WARN"), "{line}");
    for word in ["a-word", "zones", "lacks a right", "the-forgery-token"] {
        assert!(!text.contains(word), "{word}: {text}");
    }
    assert_eq!((failed_tries(&of), of.failures()), (0, 0));
}

/// Each account by its role, its group and its factor, each setting, a session and an API token, with the table of the
/// factors whole and damaged: `prove` says what the three lines of the rule say, and a whole caller has each right of
/// the account. Break: any one of the questions left out.
#[tokio::test]
async fn the_proof_is_the_rule_in_each_case() {
    use tadoru_core::Role::{Admin, Limited, Operator, Viewer};
    let of = enrolling();
    let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(200));
    let mut people = Vec::new();
    let groups = [
        ("none", None),
        ("plain", Some(Viewer)),
        ("bosses", Some(Admin)),
    ];
    for role in [Admin, Operator, Viewer, Limited] {
        for (name, group) in groups {
            for has_factor in [false, true] {
                let name = format!("{}-{name}-{has_factor}", role.label());
                let made = of.state.auth.create_account(
                    &name,
                    role,
                    None,
                    None,
                    state::Vouch::Host,
                    &by,
                    now,
                );
                let id = made.unwrap().unwrap().id;
                let mut rights = Rights::of_role(role);
                if let Some(group) = group {
                    joins(&of, &format!("of-{name}"), group, &id);
                    rights.add(&Rights::of_role(group));
                }
                let session = of.session_of(&id, now_seconds() + 600);
                let (presented, whole) = tadoru_core::Presented::generate();
                let token = state::Token {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    kind: state::TokenKind::Api,
                    label: None,
                    account: Some(id.clone()),
                    created_at: now,
                    expires_at: None,
                    spent_at: None,
                };
                of.state.auth.put_token(&token, &by, now).unwrap();
                let token = Request::builder()
                    .header("authorization", format!("Bearer {}", whole.expose()));
                if has_factor {
                    puts(&of, &id, true);
                }
                let headers = |builder: Builder| builder.headers_ref().unwrap().clone();
                people.push((name, rights, has_factor, headers(session), headers(token)));
            }
        }
    }
    let mut seen = [0; 3];
    for reads in [true, false] {
        if !reads {
            let root = of._dir.path().join("state");
            state::auth::testing::break_table(&root, "second_factors").unwrap();
        }
        for rule in [SecondFactor::Off, SecondFactor::Admins, ALL] {
            rules(&of.state, rule);
            for (name, rights, has_factor, session, token) in &people {
                for (is_session, headers) in [(true, session), (false, token)] {
                    let asked = is_session
                        && match rule {
                            SecondFactor::Off => false,
                            SecondFactor::Admins => {
                                name.contains("admin") || name.contains("bosses")
                            }
                            SecondFactor::All => true,
                        };
                    let what = format!("{name} {rule:?} {is_session} {reads}");
                    let changes = crate::auth::Changes::No;
                    let proven =
                        crate::auth::prove(&of.state, headers, None, now_seconds, changes).await;
                    let Ok(proven) = proven else {
                        panic!("{what}");
                    };
                    let (at, expected) = match &proven {
                        Proven::Whole(caller, row) => {
                            assert_eq!(&caller.rights, rights, "{what}");
                            assert_eq!(row.is_some(), is_session, "{what}");
                            (0, !asked || (reads && *has_factor))
                        }
                        Proven::MustEnroll(caller, _) => {
                            assert_eq!(caller.rights, Rights::default(), "{what}");
                            (1, asked && reads && !has_factor)
                        }
                        Proven::FactorUnread(_) => (2, asked && !reads),
                    };
                    assert!(expected, "{what}: {at}");
                    seen[at] += 1;
                }
            }
        }
    }
    // Of 24 accounts, `all` asks each and `admins` 6 + 6 of them, less the two counted twice.
    assert_eq!(seen.iter().sum::<usize>(), 2 * 3 * 24 * 2);
    assert_eq!(seen[2], 24 + 12);
    assert_eq!(seen[1], 12 + 6);
}
