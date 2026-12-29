use axum::http::Method;
use config::{DsWaitsFor, LaterDs};
use dns_proto::{Algorithm, DigestType, Ds};
use serde_json::{Value, json};
use state::{GoalChoice, Grants};
use tadoru_core::rights::Section;
use tadoru_core::{Role, ServerOrigin, SigningTask, StepDoubt, StepLook, StepWaitKind};

use super::super::last_look::tests::{DEFAULT, Place, place, zone_and_resolver};
use super::super::rollover_shown::tests::{
    NOW, SILENT, STEP, at, id, of_none, of_zone, rolls, step,
};
use super::*;
use crate::guard::zone_tests::{limited_with, new_token, on, send};
use crate::zones::tests::{call, four_zones_state};

const JSON: (&str, &str) = ("content-type", "application/json");
const START: &str = r#"{"role": "csk", "key_file": "0123456789abcdef0123456789abcdef"}"#;
const CHOICE: &str = r#"{"seen": "0123456789abcdef0123456789abcdef"}"#;
const SERVER: &str = r#"{"seen": "0123456789abcdef0123456789abcdef", "fact": "server_is_current",
    "server": "192.0.2.1:53", "confirm": "static.test"}"#;
const PARENT: &str = r#"{"seen": "0123456789abcdef0123456789abcdef", "fact": "parent_names_staying_key",
    "names_servers": false, "confirm": "static.test"}"#;

/// Each route below the one of the start, with a body that reads.
const ROUTES: [(&str, &str); 5] = [
    ("", START),
    ("/finish", CHOICE),
    ("/cancel", CHOICE),
    ("/confirm", SERVER),
    ("/confirm", PARENT),
];

fn path_of(zone: &str, route: &str) -> String {
    format!("/api/zones/{zone}/signing/rollover{route}")
}

fn on_all_zones(level: Level) -> Grants {
    Grants::new([(Section::Zones, level)], []).unwrap()
}

/// Each route refuses a caller with no credential and one with a wrong one, and names no zone.
/// Break: a handler takes a caller with no credential.
#[tokio::test]
async fn a_request_with_no_credential_is_refused() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    for (route, body) in ROUTES {
        let path = path_of("static-zone", route);
        let bare = axum::http::Request::builder()
            .method(Method::POST)
            .uri(&path)
            .header(JSON.0, JSON.1)
            .body(axum::body::Body::from(body))
            .unwrap();
        let (status, _, answer) = call(&router, bare).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {answer}");
        assert!(!answer.contains("static.test"), "{answer}");
        let wrong = send(&router, "no-token", (&Method::POST, &path), &[JSON], body).await;
        assert_eq!(wrong.0, StatusCode::UNAUTHORIZED, "{path}");
    }
}

/// A zone that the account cannot view answers as one that is not there, but for the id, and for each body. A
/// right on one zone and a right to view are no right to change its keys. An operator and a right on the section
/// come to the config manager, which signs nothing in this build.
/// Breaks: the right on any zone is enough. A view is enough.
#[tokio::test]
async fn a_request_says_nothing_of_a_hidden_zone() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let (own, _) = limited_with(&state, &on("static.test", Level::Modify));
    let (section, _) = limited_with(&state, &on_all_zones(Level::Modify));
    let (viewer, _) = limited_with(&state, &on_all_zones(Level::View));
    let router = crate::testing::router(state, crate::Door::Api);
    let ask = async |token: &str, id: &str, route: &str, body: &str| {
        let path = path_of(id, route);
        let answer = send(&router, token, (&Method::POST, &path), &[JSON], body).await;
        (answer.0, answer.2.replace(id, "ID"))
    };
    let rows = || manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
    let before = rows();
    for (route, good) in ROUTES {
        for body in [good, "{}", "{"] {
            let hidden = ask(&own, "dynamic-zone", route, body).await;
            assert_eq!(
                hidden.0,
                StatusCode::NOT_FOUND,
                "{route}, {body}: {hidden:?}"
            );
            let absent = ask(&own, "no-such-zone", route, body).await;
            assert_eq!(hidden, absent, "{route}, {body}");
            for lower in [&own, &viewer] {
                let refused = ask(lower, "static-zone", route, body).await;
                assert_eq!(refused.0, StatusCode::FORBIDDEN, "{route}: {refused:?}");
            }
        }
        for allowed in [crate::testing::TOKEN, &section] {
            let (status, answer) = ask(allowed, "static-zone", route, good).await;
            assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
            assert!(answer.contains("/problems/signing-refused"), "{answer}");
            assert!(answer.contains("cannot sign zones yet"), "{answer}");
        }
    }
    assert_eq!(rows(), before);
    assert!(!manager.roots().state.path.join("secrets").exists());
}

/// A token whose time is over is no credential, also of an account with the right. The word of the kernel counts on
/// the socket and on no other door.
/// Breaks: the end of a token is not asked. The word of the kernel counts on each door.
#[tokio::test]
async fn an_ended_token_and_the_socket_have_their_own_answers() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let (_, account) = limited_with(&state, &on_all_zones(Level::Modify));
    let token = |ends| new_token(&state, &account, ends);
    let (good, ended) = (token(None), token(Some(UnixSeconds::new(200))));
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    for (route, body) in ROUTES {
        let path = path_of("static-zone", route);
        for (token, status) in [(&good, 409), (&ended, 401)] {
            let answer = send(&router, token, (&Method::POST, &path), &[JSON], body).await;
            assert_eq!(answer.0, status, "{path}: {answer:?}");
        }
        for (door, status) in [(&socket, 409), (&router, 401)] {
            let mut request = axum::http::Request::builder()
                .method(Method::POST)
                .uri(&path)
                .header(JSON.0, JSON.1)
                .body(axum::body::Body::from(body))
                .unwrap();
            let local = crate::Local { uid: 0, pid: None };
            request.extensions_mut().insert(local);
            let answer = call(door, request).await;
            assert_eq!(answer.0, status, "{path}: {answer:?}");
        }
    }
}

/// A request that does not hold together is refused, and nothing of it is taken for another one.
/// Breaks: a field that is not known is left out. `If-Match` is not looked at. The typed name is not compared.
/// A field of the other fact is taken.
#[tokio::test]
async fn a_request_that_does_not_hold_together_is_refused() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let ask = async |route: &str, headers: &[(&str, &str)], body: &str| {
        let path = path_of("static-zone", route);
        let token = crate::testing::TOKEN;
        let answer = send(&router, token, (&Method::POST, &path), headers, body).await;
        (answer.0.as_u16(), answer.2)
    };
    for (route, good) in ROUTES {
        let more = good.replacen('{', r#"{"more": true, "#, 1);
        for (case, headers, body, status) in [
            ("no JSON", &[JSON][..], "{", 400),
            ("no type", &[], good, 415),
            ("nothing", &[JSON], "{}", 422),
            ("another field", &[JSON], &more, 422),
            ("a tag", &[JSON, ("if-match", "\"7\"")], good, 400),
            ("an empty key", &[JSON, ("idempotency-key", " ")], good, 400),
        ] {
            let answer = ask(route, headers, body).await;
            assert_eq!(answer.0, status, "{route}, {case}: {answer:?}");
        }
    }
    let of = |more: Value| {
        let mut body = json!({"seen": STEP, "confirm": "static.test"});
        let fields = body.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        body.to_string()
    };
    let server = "server_is_current";
    let parent = "parent_names_staying_key";
    for (more, status) in [
        (
            json!({"fact": server, "server": SILENT, "confirm": "Static.Test."}),
            409,
        ),
        (
            json!({"fact": server, "server": SILENT, "confirm": "other.test"}),
            400,
        ),
        (
            json!({"fact": server, "server": SILENT, "confirm": ""}),
            400,
        ),
        (json!({"fact": server}), 400),
        (
            json!({"fact": server, "server": SILENT, "names_servers": false}),
            400,
        ),
        (json!({"fact": server, "server": "192.0.2.1"}), 422),
        (json!({"fact": parent}), 400),
        (
            json!({"fact": parent, "server": SILENT, "names_servers": true}),
            400,
        ),
        (json!({"fact": "other", "server": SILENT}), 422),
    ] {
        let answer = ask("/confirm", &[JSON], &of(more.clone())).await;
        assert_eq!(answer.0, status, "{more}: {answer:?}");
    }
    for body in [
        r#"{"role": "rsa", "key_file": "00"}"#,
        r#"{"role": "zsk"}"#,
        r#"{"role": "zsk", "key_file": null}"#,
    ] {
        assert_eq!(ask("", &[JSON], body).await.0, 422, "{body}");
    }
}

impl Place {
    /// What a statement of `caller` rests on, a minute after a look at `step`. The first value says whether it
    /// counts, and the second whether it has the sources of the look.
    fn rests(&self, caller: &auth::Caller, step: StepLook, stated: Stated) -> (bool, bool) {
        self.rests_with(caller, (step, |_| {}), &rolls(KeyRole::Csk, FINISH), stated)
    }

    fn rests_with(
        &self,
        caller: &auth::Caller,
        (step, edit): (StepLook, impl Fn(&mut tadoru_core::SigningLooks)),
        shown: &SigningShown,
        stated: Stated,
    ) -> (bool, bool) {
        let mut looks = self.looks(step);
        edit(&mut looks);
        let mark = looks.zones["static-zone"].sources.mark;
        let now = UnixSeconds::new(NOW);
        let of = (&id(), shown);
        let rests = rests_on(&self.state, caller, of, (STEP, stated), &looks, now);
        assert!(
            rests
                .as_ref()
                .is_none_or(|rests| rests.sources.mark == mark)
        );
        (
            rests.as_ref().is_some_and(|rests| rests.counts),
            rests.is_some(),
        )
    }
}

const FINISH: Option<GoalChoice> = Some(GoalChoice::Finish);

fn server(at: &str) -> Stated {
    Stated::Server(at.parse().unwrap())
}

/// A statement about a server counts where the look can take one and the account can see the address, and its
/// sources go along in each case. So the config manager gives each address the same answer.
/// Breaks: each point is left out once. An address that the look does not take has no sources, so its answer is
/// another one. An IPv4 address inside an IPv6 one is another server.
#[tokio::test]
async fn a_statement_counts_for_a_silent_server_that_the_caller_sees() {
    let place = place();
    let on_zone = place.caller(&on("static.test", Level::Modify)).await;
    let all = place.caller(&zone_and_resolver()).await;
    const LATER: &str = "192.0.2.77:53";
    const ROOT: &str = "192.0.2.78:53";
    let mut seen = step();
    let root = tadoru_core::ZoneServer {
        from_settings: true,
        ..at(ROOT, ServerOrigin::Delegation)
    };
    seen.can_be_stated = vec![
        at(SILENT, ServerOrigin::Delegation),
        at(DEFAULT, ServerOrigin::NotifyTarget),
        // The report has a bound, and this one is past it.
        at(LATER, ServerOrigin::NsSet),
        root,
    ];
    seen.missing = vec![
        of_zone(StepDoubt::Silent, SILENT, ServerOrigin::Delegation),
        of_zone(StepDoubt::Silent, DEFAULT, ServerOrigin::NotifyTarget),
    ];
    for (caller, server_at, counts) in [
        (&on_zone, SILENT, true),
        (&on_zone, "[::ffff:192.0.2.1]:53", true),
        (&on_zone, "192.0.2.1:5353", false),
        // Only the settings of the resolver name it, which this account cannot view.
        (&on_zone, DEFAULT, false),
        (&all, DEFAULT, true),
        (&on_zone, LATER, true),
        // A root hint of the settings.
        (&on_zone, ROOT, false),
        (&all, ROOT, true),
        (&all, "192.0.2.99:53", false),
    ] {
        let rests = place.rests(caller, seen.clone(), server(server_at));
        assert_eq!(rests, (counts, true), "{server_at}");
    }
}

/// Without a look of now at the step that the person saw, nothing counts and no source is there, so the config
/// manager refuses the statement.
/// Breaks: the mark of the step is not compared. The age of the look, the state of the task or the servers of now
/// are not asked.
#[tokio::test]
async fn a_statement_needs_a_look_of_now_at_its_step() {
    let place = place();
    let caller = place.caller(&zone_and_resolver()).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let other = StepLook {
        seen: String::from("the step before"),
        ..step()
    };
    assert_eq!(place.rests(&caller, other, server(SILENT)), (false, false));
    type Edit = fn(&mut tadoru_core::SigningLooks);
    let edits: [(&str, Edit); 5] = [
        ("no look", |looks| looks.zones.clear()),
        ("stopped", |looks| looks.task = SigningTask::Stopped),
        ("old", |looks| {
            let look = looks.zones.get_mut("static-zone").unwrap();
            look.at = UnixSeconds::new(NOW - 7_201);
        }),
        ("no step", |looks| {
            looks.zones.get_mut("static-zone").unwrap().step = None;
        }),
        ("now", |_| {}),
    ];
    for (case, edit) in edits {
        let mut looks = place.looks(step());
        edit(&mut looks);
        let is_now = case == "now";
        let (of, now) = ((&id(), &shown), UnixSeconds::new(NOW));
        let rests = rests_on(
            &place.state,
            &caller,
            of,
            (STEP, server(SILENT)),
            &looks,
            now,
        );
        let found = (
            rests.as_ref().is_some_and(|rests| rests.counts),
            rests.is_some(),
        );
        assert_eq!(found, (is_now, is_now), "{case}");
    }
    let moved = |looks: &mut tadoru_core::SigningLooks| {
        looks.zones.get_mut("static-zone").unwrap().sources.mark = [9; 32];
    };
    let rests = place.rests_with(&caller, (step(), moved), &shown, server(SILENT));
    assert_eq!(rests, (false, false));
}

/// A statement about the parent has the scope that the read asks for now, or it rests on nothing. What the read does
/// not offer is refused: before the wait for the DNSKEY set or for the old key is over, and where the task says that
/// a server speaks against it.
/// Breaks: the scope is not compared. A statement passes that the read does not ask for. It passes too early where
/// the servers that the parent names are the one thing that lacks.
#[tokio::test]
async fn a_statement_about_the_parent_has_the_scope_of_the_read() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::Modify)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    for lacks_servers_by_parent in [false, true] {
        for parent_can_be_stated in [false, true] {
            for (kind, is_over) in [
                (StepWaitKind::Ds, false),
                (StepWaitKind::Dnskey, false),
                (StepWaitKind::Dnskey, true),
                (StepWaitKind::OldKey, false),
            ] {
                let mut step = step();
                step.missing = vec![of_none(StepDoubt::ParentServers)];
                step.lacks_servers_by_parent = lacks_servers_by_parent;
                step.parent_can_be_stated = parent_can_be_stated;
                (step.waits[0].kind, step.waits[0].is_over) = (kind, is_over);
                let offered = parent_can_be_stated && (is_over || kind == StepWaitKind::Ds);
                let row = place.rollover(&caller, &shown, step.clone());
                let facts = row["facts"].as_array().cloned().unwrap_or_default();
                let read = facts
                    .iter()
                    .find(|fact| fact["fact"] == "parent_names_staying_key");
                let scope = read.map(|fact| fact["names_servers"] == true);
                assert_eq!(
                    scope,
                    offered.then_some(lacks_servers_by_parent),
                    "{step:?}"
                );
                for names_servers in [false, true] {
                    let has_sources = scope == Some(names_servers);
                    let stated = Stated::Parent { names_servers };
                    let rests = place.rests(&caller, step.clone(), stated);
                    assert_eq!(rests, (false, has_sources), "{names_servers}: {step:?}");
                }
            }
        }
    }
}

/// The name of a command has the caller, the zone, the request and each part of the body. A request with no key
/// is a command of its own each time.
/// Breaks: the body, the zone or the request is left out of the identity.
#[tokio::test]
async fn a_repeat_is_the_same_request_of_the_same_caller() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let mut callers = Vec::new();
    for _ in 0..2 {
        let (token, _) = limited_with(&state, &on_all_zones(Level::Modify));
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let client = Client(None, None, false);
        let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds);
        callers.push(caller.await.unwrap());
    }
    let mut keyed = HeaderMap::new();
    keyed.insert("idempotency-key", "k".parse().unwrap());
    let named = |caller: &auth::Caller, zone: &str, verb, seen: &str, again| {
        let id = ZoneId::new(zone).unwrap();
        let asked = RolloverChoiceAsked {
            seen: String::from(seen),
            again,
        };
        let (command, sent) = command_of(&keyed, caller, &id, (verb, &asked)).unwrap();
        assert_eq!(sent, SentAgain::ByKey);
        command
    };
    let first = named(&callers[0], "static-zone", Verb::Finish, "a", false);
    let same = named(&callers[0], "static-zone", Verb::Finish, "a", false);
    assert_eq!(first, same);
    for other in [
        named(&callers[1], "static-zone", Verb::Finish, "a", false),
        named(&callers[0], "dynamic-zone", Verb::Finish, "a", false),
        named(&callers[0], "static-zone", Verb::Cancel, "a", false),
        named(&callers[0], "static-zone", Verb::Finish, "b", false),
        named(&callers[0], "static-zone", Verb::Finish, "a", true),
    ] {
        assert_ne!(first, other);
    }
    let bare = HeaderMap::new();
    let new = || command_of(&bare, &callers[0], &id(), (Verb::Start, &"body")).unwrap();
    let (one, two) = (new(), new());
    assert_eq!(one.1, SentAgain::IsNew);
    assert_ne!(one.0, two.0);
}

fn ds() -> Ds<'static> {
    let algorithm = Algorithm::ECDSAP256SHA256;
    Ds::new(4711, algorithm, DigestType::SHA256, vec![7; 32])
}

/// The answer of a start has the DS record with the state `wait` for a key that the parent names, and nothing of
/// the parent for a ZSK. A reason goes through the words that the caller can read.
/// Breaks: the DS record has the state of one to add. A ZSK gets one. The reason of a key file is as it is.
#[test]
fn a_start_says_what_the_parent_must_not_have_yet() {
    let of = |ds, problem: Option<&str>| {
        let started = RolloverStarted {
            tag: 4711,
            algorithm: Algorithm::ECDSAP256SHA256,
            serial: problem.is_none().then_some(9),
            ds,
            problem: problem.map(String::from),
        };
        let row = RolloverStartedRow::of(started, |_| String::from("told"));
        serde_json::to_value(row).unwrap()
    };
    let later = |waits_for| {
        Ok(StartedDs::Later(LaterDs {
            ds: ds(),
            waits_for,
        }))
    };
    let mut row = of(later(DsWaitsFor::Version), None);
    let words = row["words"].take();
    let words = words.as_str().unwrap();
    assert!(words.starts_with("do not give this DS record"), "{words}");
    assert!(words.contains("trust anchor"), "{words}");
    let expected = json!({"tag": 4711, "algorithm": "ecdsap256sha256", "serial": 9, "words": null,
        "ds": {"record": ds().to_string(), "state": "wait"}});
    assert_eq!(row, expected);

    let zsk = of(Ok(StartedDs::NoneOfAZsk), Some("why"));
    assert_eq!((zsk.get("ds"), zsk.get("serial")), (None, None));
    assert_eq!(zsk["problem"], "told");
    let words = zsk["words"].as_str().unwrap();
    assert!(
        !words.contains("parent") && !words.contains("DS"),
        "{words}"
    );

    let other = of(Ok(StartedDs::OtherKeyFile), None);
    assert_eq!(other.get("ds"), None);
    let unread = of(Err(config::command::KeyFileFault::NameTaken), None);
    assert_eq!((unread.get("ds"), &unread["words"]), (None, &json!("told")));
}

/// Each refusal has the type and the status that a page can act on. No answer names a file of the keys.
/// Breaks: a change that runs, one that does not, and a step that moved have one type. The servers of another
/// list are a refusal as each other one. The words of a key file come as they are.
#[tokio::test]
async fn each_refusal_has_its_type() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let (token, _) = limited_with(&state, &on("static.test", Level::Modify));
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let client = Client(None, None, false);
    let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds);
    let caller = caller.await.unwrap();
    let own = CommandId::new("own").unwrap();
    let zone = id();
    let role = KeyRole::Csk;
    let file = "secrets/dnssec/static-zone/keys.toml";
    let failed = |problem: &str| CommandError::AlreadyFailed {
        id: own.clone(),
        problem: String::from(problem),
    };
    let not_settled = |command: &str| CommandError::NotSettled {
        command: CommandId::new(command).unwrap(),
    };
    let fault = || config::command::KeyFileFault::NameTaken;
    let starts: Vec<(StartRefused, u16, &str)> = vec![
        (StartRefused::NotOpen, 409, "signing-refused"),
        (
            StartRefused::OtherKeyFile(zone.clone()),
            409,
            "signing-changed",
        ),
        (
            StartRefused::Runs {
                zone: zone.clone(),
                role,
            },
            409,
            "rollover-runs",
        ),
        (
            StartRefused::KeysChange {
                zone: zone.clone(),
                command: Some(own.clone()),
            },
            409,
            "not-settled",
        ),
        (
            StartRefused::KeysChange {
                zone: zone.clone(),
                command: None,
            },
            409,
            "signing-refused",
        ),
        (StartRefused::NotFree(zone.clone()), 409, "signing-refused"),
        (
            StartRefused::OtherRole {
                zone: zone.clone(),
                role,
            },
            409,
            "signing-refused",
        ),
        (StartRefused::Rsa(zone.clone()), 409, "signing-refused"),
        (StartRefused::NotOnTheHost, 409, "signing-refused"),
        (StartRefused::SameKey(zone.clone()), 409, "signing-refused"),
        (StartRefused::Moved(zone.clone()), 409, "signing-refused"),
        (
            StartRefused::DsNotReady(zone.clone()),
            409,
            "signing-refused",
        ),
        (
            StartRefused::NotKnown {
                command: own.clone(),
                problem: String::from(file),
                fault: fault(),
            },
            409,
            "signing-unknown",
        ),
        (not_settled("own").into(), 409, "not-settled"),
        (not_settled("another").into(), 409, "not-settled"),
        (failed(file).into(), 409, "already-refused"),
        (CommandError::Stopping.into(), 503, "stopping"),
    ];
    for (error, status, kind) in starts {
        let case = format!("{error:?}");
        let told = start_refusal(&state, &caller, (&zone, (&own, SentAgain::ByKey)), error);
        assert_eq!(told.status, status, "{case}: {told:?}");
        if kind != "stopping" {
            assert_eq!(told.kind, format!("/problems/{kind}"), "{case}");
        }
        assert!(!told.detail.contains("keys.toml"), "{case}: {told:?}");
        assert!(!told.detail.contains("retired one"), "{case}: {told:?}");
    }
    let by_row = |error: OverrideError| SayRefused::Override(error);
    let at = "[fe80::1]:53".parse().unwrap();
    let says: Vec<(SayRefused, u16, &str)> = vec![
        (SayRefused::NotOpen, 409, "signing-refused"),
        (SayRefused::NoRollover(zone.clone()), 409, "no-rollover"),
        (SayRefused::TooLate(zone.clone()), 409, "signing-refused"),
        (
            SayRefused::NotOfTheParent(zone.clone()),
            409,
            "signing-refused",
        ),
        (SayRefused::NoVersion(zone.clone()), 409, "signing-refused"),
        (SayRefused::NoGoal(zone.clone()), 409, "signing-refused"),
        (
            SayRefused::TooMany {
                zone: zone.clone(),
                next: UnixSeconds::new(NOW),
            },
            409,
            "signing-refused",
        ),
        (SayRefused::OfOneLink(at), 400, "bad-request"),
        (SayRefused::NoPort, 400, "bad-request"),
        (SayRefused::NotFree(zone.clone()), 409, "signing-refused"),
        (
            SayRefused::NotRead {
                zone: zone.clone(),
                fault: fault(),
            },
            409,
            "signing-refused",
        ),
        (SayRefused::LookAgain(zone.clone()), 409, "signing-changed"),
        (
            SayRefused::OtherServers(zone.clone()),
            409,
            "signing-changed",
        ),
        (
            by_row(OverrideError::NotSettled(String::from("x"))),
            409,
            "not-settled",
        ),
        (by_row(OverrideError::Changed), 409, "signing-changed"),
        (
            by_row(OverrideError::NotKnown(own.clone())),
            409,
            "signing-unknown",
        ),
        (
            by_row(OverrideError::OtherCommand(own.clone())),
            409,
            "signing-refused",
        ),
        (
            by_row(OverrideError::Refused(String::from(file))),
            409,
            "signing-refused",
        ),
        (
            by_row(OverrideError::NotRecorded(String::from(file))),
            500,
            "storage",
        ),
        (
            by_row(OverrideError::OutcomeUnread(String::from(file))),
            500,
            "outcome-unread",
        ),
        (not_settled("another").into(), 409, "not-settled"),
    ];
    for (error, status, kind) in says {
        let case = format!("{error:?}");
        let told = said_refusal(&state, &caller, &zone, error);
        assert_eq!(told.status, status, "{case}: {told:?}");
        assert_eq!(told.kind, format!("/problems/{kind}"), "{case}");
        assert!(!told.detail.contains("keys.toml"), "{case}: {told:?}");
        assert!(!told.detail.contains("retired one"), "{case}: {told:?}");
    }
    let servers = said_refusal(
        &state,
        &caller,
        &zone,
        SayRefused::OtherServers(zone.clone()),
    );
    assert!(
        servers.detail.contains("look at the servers"),
        "{servers:?}"
    );
}

/// The look for the answer of a repeat changes nothing. So where it runs out of time, the answer is the one of a
/// read, and the person can send the request again.
/// Break: it says that the change still runs.
#[tokio::test]
async fn a_late_look_for_an_answer_is_a_read() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
    let (ends, end) = std::sync::mpsc::channel::<()>();
    let late = in_ledger(&state, deadline, move |_| end.recv().is_ok()).await;
    ends.send(()).unwrap();
    let late = late.unwrap_err();
    assert_eq!(late.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(late.headers()[header::RETRY_AFTER], "1");
    let text = axum::body::to_bytes(late.into_body(), 1 << 16)
        .await
        .unwrap();
    let text: Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(text["type"], "/problems/signing-busy");
}
