//! The ways to become an administrator through the routes: each asks for the person again.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::{PASSWORD, door, during, kind, person_until, with_body};
use crate::routes::now_seconds;
use crate::routes::tests::{call, person, signed};

const WRONG: &str = "not the passphrase";

/// Who and what the changes are about.
pub(super) struct Town {
    /// A viewer who is on.
    pub(super) bob: String,
    /// Off, with the role `admin`.
    off: String,
    /// A group with the role `admin`.
    chiefs: String,
    /// A group with the role `viewer`.
    crew: String,
}

pub(super) fn town(state: &crate::ApiState) -> Town {
    let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(200));
    let host = state::Vouch::Host;
    let account = |name: &str, role| {
        let made = state.auth.create_account(
            name,
            role,
            None,
            Some(crate::testing::verifier()),
            host,
            &by,
            now,
        );
        made.unwrap().unwrap().id
    };
    let group = |name: &str, role| {
        let made = state.auth.create_account_group(name, role, host, &by, now);
        match made.unwrap() {
            state::GroupMade::Applied(group) => group.id,
            other => panic!("{other:?}"),
        }
    };
    let off = account("off-boss", Role::Admin);
    let change = state::Change {
        disabled: Some(true),
        ..state::Change::default()
    };
    let changed = state.auth.change_account(&off, &change, host, &by, now);
    assert!(matches!(changed.unwrap(), state::Changed::Applied { .. }));
    Town {
        bob: account("bob", Role::Viewer),
        off,
        chiefs: group("chiefs", Role::Admin),
        crew: group("crew", Role::Viewer),
    }
}

/// Each change that needs the proof: the method, the path and the body with no proof.
pub(super) fn ways(town: &Town) -> Vec<(&'static str, String, Value)> {
    let account = |id: &str| format!("/api/accounts/{id}");
    let groups = "/api/account-groups";
    vec![
        (
            "POST",
            String::from("/api/accounts"),
            json!({"name": "new", "role": "admin"}),
        ),
        (
            "POST",
            String::from("/api/accounts"),
            json!({"name": "new", "role": "limited", "password": "a first long passphrase"}),
        ),
        ("PATCH", account(&town.bob), json!({"role": "admin"})),
        ("PATCH", account(&town.off), json!({"disabled": false})),
        (
            "PUT",
            format!("{}/password", account(&town.bob)),
            json!({"password": "another long passphrase"}),
        ),
        (
            "POST",
            String::from(groups),
            json!({"name": "new", "role": "admin"}),
        ),
        (
            "PATCH",
            format!("{groups}/{}", town.crew),
            json!({"role": "admin"}),
        ),
        (
            "PUT",
            format!("{groups}/{}/members/{}", town.chiefs, town.bob),
            json!({}),
        ),
    ]
}

/// `body` with the proof of this password.
fn proved(body: &Value, password: &str) -> String {
    let mut body = body.clone();
    body["proof"] = json!({"password": password});
    body.to_string()
}

/// What the store holds of the accounts and the groups, with the history.
pub(super) fn image(state: &crate::ApiState) -> String {
    format!(
        "{:?} {:?} {:?}",
        state.auth.accounts().unwrap(),
        state.auth.account_groups().unwrap(),
        state.auth.account_changes(1000).unwrap()
    )
}

pub(super) fn setting(answer: &str) -> Option<String> {
    let problem: Value = serde_json::from_str(answer).unwrap();
    problem["setting"].as_str().map(str::to_owned)
}

/// Each way: a session with no proof gets 403 `proof-needed` with `setting`. An API token gets it with no `setting`,
/// with no password, with a wrong one and with the right one, and counts no try. A wrong password is 401 and counts
/// once. None of them writes, and none repeats the password. The right proof makes the change. Break: give the
/// word of the host in one route, or take the proof of a token.
#[tokio::test]
async fn each_way_asks_a_person() {
    for way in 0..8 {
        let (_dir, state, router) = door();
        let (kept, _logging) = crate::testing::capture();
        let town = town(&state);
        let (method, path, body) = ways(&town).swap_remove(way);
        let name = format!("{method} {path} {body}");
        let before = image(&state);

        let bare = with_body(person(&state.auth), method, &path, &body.to_string());
        let (status, answer) = call(&router, bare).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {answer}");
        assert!(kind(&answer).ends_with("proof-needed"), "{name}: {answer}");
        assert_eq!(setting(&answer).as_deref(), Some("proof"), "{name}");

        for body in [
            body.to_string(),
            proved(&body, WRONG),
            proved(&body, PASSWORD),
        ] {
            let (status, answer) = call(&router, with_body(signed(), method, &path, &body)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {answer}");
            assert!(kind(&answer).ends_with("proof-needed"), "{name}: {answer}");
            assert_eq!(setting(&answer), None, "{name}: {answer}");
            assert!(!answer.contains(PASSWORD) && !answer.contains(WRONG));
        }
        assert_eq!(state.attempts.accounts_counted(), (0, false), "{name}");

        let wrong = with_body(person(&state.auth), method, &path, &proved(&body, WRONG));
        let (status, answer) = call(&router, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {answer}");
        assert_eq!(setting(&answer).as_deref(), Some("proof"), "{name}");
        assert!(!answer.contains(WRONG), "{name}: {answer}");
        assert_eq!(state.attempts.accounts_counted().0, 1, "{name}");
        assert_eq!(image(&state), before, "{name}: a refusal wrote");

        let right = with_body(person(&state.auth), method, &path, &proved(&body, PASSWORD));
        let (status, answer) = call(&router, right).await;
        assert!(status.is_success(), "{name}: {status} {answer}");
        assert!(!answer.contains(PASSWORD), "{name}: {answer}");
        assert_ne!(image(&state), before, "{name}: nothing is written");

        // The log has one line for the refusals with no proof, and no password and no word of a missing right.
        let log = kept.text();
        assert_eq!(
            log.matches("needs a proof of the person").count(),
            1,
            "{log}"
        );
        for word in [PASSWORD, WRONG, "long passphrase", "lacks a right"] {
            assert!(!log.contains(word), "{name}: {log}");
        }
    }
}

/// One count for all of them and for a change of the own password: wrong passwords at different routes add up, and
/// the last try closes each route and the new token, with the right password too. Break: count under another key
/// than the change of the own password.
#[tokio::test]
async fn the_wrong_passwords_of_all_routes_have_one_count() {
    let (_dir, state, router) = door();
    let ways = ways(&town(&state));
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    for _ in 0..2 {
        let body = json!({"password": "a new long passphrase", "current": WRONG}).to_string();
        let path = format!("/api/accounts/{tester}/password");
        let own = with_body(person(&state.auth), "PUT", &path, &body);
        assert_eq!(call(&router, own).await.0, StatusCode::UNAUTHORIZED);
    }
    for (turn, (method, path, body)) in ways.iter().enumerate() {
        let wrong = with_body(person(&state.auth), method, path, &proved(body, WRONG));
        let (status, answer) = call(&router, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{turn}: {answer}");
    }
    let before = image(&state);
    let token = ("POST", String::from("/api/tokens"), json!({}));
    for (method, path, body) in ways.iter().chain([&token]) {
        let right = with_body(person(&state.auth), method, path, &proved(body, PASSWORD));
        let (status, answer) = call(&router, right).await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "{method} {path}: {answer}"
        );
    }
    assert_eq!(image(&state), before);
}

/// What happens to the person while the request waits for the hash.
#[derive(Debug, Clone, Copy)]
enum Between {
    Nothing,
    LostRole,
    WentOff,
    /// The group takes the role away, which moves no mark.
    LostGroup,
}

/// The person must still be an administrator in the write. Break: ask for the mark alone, or read the rights
/// before the hash.
#[tokio::test]
async fn a_person_who_is_no_administrator_by_the_write_changes_nothing() {
    for between in [
        Between::Nothing,
        Between::LostRole,
        Between::WentOff,
        Between::LostGroup,
    ] {
        for way in [2, 4, 7] {
            let (_dir, state, router) = door();
            let town = town(&state);
            let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(300));
            let host = state::Vouch::Host;
            let tester = state.auth.account_named("tester").unwrap().unwrap().id;
            let set = |change: state::Change| {
                let changed = state.auth.change_account(&tester, &change, host, &by, now);
                assert!(matches!(changed.unwrap(), state::Changed::Applied { .. }));
            };
            let role = |role| state::Change {
                role: Some(role),
                ..state::Change::default()
            };
            if matches!(between, Between::LostGroup) {
                let added = state
                    .auth
                    .add_group_member(&town.chiefs, &tester, host, &by, now);
                assert_eq!(added.unwrap(), state::MemberAdded::Applied);
                set(role(Role::Viewer));
            }
            let (method, path, body) = ways(&town).swap_remove(way);
            let ask = |password: &str| {
                let builder = person_until(&state.auth, now_seconds() + 600);
                with_body(builder, method, &path, &proved(&body, password))
            };
            let probe = ask(WRONG);
            let seen = std::cell::Cell::new(None);
            let (status, answer) = during(
                &state,
                &router,
                probe,
                || ask(PASSWORD),
                || async {
                    match between {
                        Between::Nothing => {}
                        Between::LostRole => set(role(Role::Operator)),
                        Between::WentOff => set(state::Change {
                            disabled: Some(true),
                            ..state::Change::default()
                        }),
                        Between::LostGroup => assert!(
                            state
                                .auth
                                .remove_group_member(
                                    &town.chiefs,
                                    &tester,
                                    state::Vouch::Host,
                                    &by,
                                    now
                                )
                                .unwrap()
                                .unwrap()
                        ),
                    }
                    seen.set(Some(image(&state)));
                },
            )
            .await;
            let name = format!("{between:?}: {method} {path}");
            let before = seen.take().unwrap();
            if matches!(between, Between::Nothing) {
                assert!(status.is_success(), "{name}: {status} {answer}");
                assert_ne!(image(&state), before, "{name}");
                continue;
            }
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {answer}");
            assert!(answer.contains("account changed"), "{name}: {answer}");
            assert_eq!(setting(&answer), None, "{name}: {answer}");
            assert_eq!(image(&state), before, "{name}: it wrote");
        }
    }
}

/// The right of a request or its credential goes between the check of the route and the write of a route that takes a
/// request with no proof. The answer is 403 or 401, nothing changes, and the log names the missing right. With both in
/// place each route does its work. Break: one route gives the word of the host, or the two answers change places.
#[cfg(debug_assertions)]
#[test]
fn a_right_that_goes_before_the_write_changes_no_account_and_no_group() {
    // One blocking thread, which the test holds. So the write waits, and the reads of the check run at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    for way in 0..10 {
        for wanted in [
            None,
            Some(StatusCode::FORBIDDEN),
            Some(StatusCode::UNAUTHORIZED),
        ] {
            runtime.block_on(async {
                let (_dir, mut state, _manager, token) = crate::testing::served_as(Role::Limited);
                state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
                let router = crate::testing::router(state.clone(), crate::Door::Socket);
                let (kept, _logging) = crate::testing::capture();
                let town = town(&state);
                let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(300));
                let host = state::Vouch::Host;
                let tester = state.auth.account_named("tester").unwrap().unwrap().id;
                for (group, account) in [(&town.chiefs, &tester), (&town.crew, &town.off)] {
                    let added = state.auth.add_group_member(group, account, host, &by, now);
                    assert_eq!(added.unwrap(), state::MemberAdded::Applied);
                }

                let (bob, groups) = (format!("/api/accounts/{}", town.bob), "/api/account-groups");
                let crew = format!("{groups}/{}", town.crew);
                let rights =
                    || json!({"sections": [{"section": "blocking", "level": "view"}], "zones": []});
                // With the reads of the store before the write, or before the first other wait.
                let (method, path, body, first) = [
                    (
                        "POST",
                        String::from("/api/accounts"),
                        json!({"name": "new", "role": "viewer"}),
                        1,
                    ),
                    ("PATCH", bob.clone(), json!({"display": "Bob"}), 2),
                    ("DELETE", bob.clone(), json!({}), 2),
                    ("PUT", format!("{bob}/rights"), rights(), 1),
                    (
                        "POST",
                        String::from(groups),
                        json!({"name": "new", "role": "viewer"}),
                        1,
                    ),
                    ("PATCH", crew.clone(), json!({"role": "operator"}), 1),
                    ("DELETE", crew.clone(), json!({}), 1),
                    ("PUT", format!("{crew}/members/{}", town.bob), json!({}), 1),
                    (
                        "DELETE",
                        format!("{crew}/members/{}", town.off),
                        json!({}),
                        1,
                    ),
                    ("PUT", format!("{crew}/rights"), rights(), 1),
                ]
                .into_iter()
                .nth(way)
                .unwrap();
                let name = format!("{method} {path}, {wanted:?}");

                let (let_go, held) = std::sync::mpsc::channel::<()>();
                let thread = tokio::task::spawn_blocking(move || held.recv());
                let builder = axum::http::Request::builder()
                    .header("authorization", format!("Bearer {token}"));
                let request = with_body(builder, method, &path, &body.to_string());
                let asked = tokio::spawn({
                    let router = router.clone();
                    async move { call(&router, request).await }
                });
                let reads = || {
                    let started = &state.auth_reads.started;
                    started.load(std::sync::atomic::Ordering::SeqCst)
                };
                let bound = std::time::Duration::from_secs(10);
                assert!(
                    crate::testing::within(bound, || reads() >= first).await,
                    "{name}"
                );
                assert!(!asked.is_finished(), "{name}");
                match wanted {
                    None => {}
                    Some(StatusCode::FORBIDDEN) => {
                        let gone =
                            state
                                .auth
                                .remove_group_member(&town.chiefs, &tester, host, &by, now);
                        assert_eq!(gone.unwrap(), Ok(true));
                    }
                    Some(_) => {
                        let set = state.auth.set_password(
                            &tester,
                            crate::testing::verifier(),
                            None,
                            host,
                            &by,
                            now,
                        );
                        assert!(matches!(set, Ok(state::Replaced::Applied { .. })));
                    }
                }
                let before = image(&state);
                let_go.send(()).unwrap();
                let (status, answer) = asked.await.unwrap();
                match wanted {
                    None => assert!(status.is_success(), "{name}: {status} {answer}"),
                    Some(wanted) => {
                        assert_eq!(status, wanted, "{name}: {answer}");
                        assert_eq!(setting(&answer), None, "{name}: {answer}");
                    }
                }
                assert_eq!(image(&state) == before, wanted.is_some(), "{name}");
                let refused = kept.text().contains("the role `admin`");
                assert_eq!(refused, wanted == Some(StatusCode::FORBIDDEN), "{name}");
                thread.await.unwrap().unwrap();
            });
        }
    }
}

/// A change that makes no administrator needs no proof, from a session and from a token. A proof that comes with it
/// is checked in any case: a wrong password refuses it, and a token gives none. Break: check the proof only where
/// the write needs it.
#[tokio::test]
async fn a_proof_that_is_not_needed_is_still_checked() {
    let (_dir, state, router) = door();
    let town = town(&state);
    let path = format!("/api/accounts/{}", town.bob);
    let shown = |name: &str| json!({"display": name});
    for (builder, name) in [(person(&state.auth), "Bob"), (signed(), "Robert")] {
        let request = with_body(builder, "PATCH", &path, &shown(name).to_string());
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(answer.contains(name), "{answer}");
    }
    let before = image(&state);
    for (builder, password, status) in [
        (person(&state.auth), WRONG, StatusCode::UNAUTHORIZED),
        (signed(), PASSWORD, StatusCode::FORBIDDEN),
    ] {
        let request = with_body(builder, "PATCH", &path, &proved(&shown("Bobby"), password));
        let (answered, answer) = call(&router, request).await;
        assert_eq!(answered, status, "{answer}");
    }
    assert_eq!(image(&state), before);
    let request = with_body(
        person(&state.auth),
        "PATCH",
        &path,
        &proved(&shown("Bobby"), PASSWORD),
    );
    assert_eq!(call(&router, request).await.0, StatusCode::OK);
}

/// A change of the own password takes no proof beside the current one, and checks no password then: more tries than
/// the count allows get the same answer, and a change with the current password alone still lands. Break: check the
/// proof first.
#[tokio::test]
async fn a_change_of_the_own_password_takes_no_proof() {
    let (_dir, state, router) = door();
    let before = image(&state);
    let own = state.auth.account_named("tester").unwrap().unwrap().id;
    let path = format!("/api/accounts/{own}/password");
    let change = json!({"password": "a new long passphrase", "current": PASSWORD});
    for turn in 0..12 {
        let password = if turn % 2 == 0 { WRONG } else { PASSWORD };
        let request = with_body(
            person(&state.auth),
            "PUT",
            &path,
            &proved(&change, password),
        );
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{turn}: {answer}");
        assert_eq!(kind(&answer), "/problems/proof-not-taken");
        assert_eq!(setting(&answer).as_deref(), Some("proof"));
        assert!(!answer.contains(password), "{answer}");
    }
    assert_eq!(image(&state), before);
    let request = with_body(person(&state.auth), "PUT", &path, &change.to_string());
    let (status, answer) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// One request makes an account with its first password, and that person logs in with it. One that is too short makes
/// nothing. Break: leave the password out of the write.
#[tokio::test]
async fn a_new_account_can_have_its_first_password() {
    let (_dir, state, router) = door();
    let make = |password: &str| {
        let body = json!({"name": "carol", "role": "operator", "password": password});
        with_body(
            person(&state.auth),
            "POST",
            "/api/accounts",
            &proved(&body, PASSWORD),
        )
    };
    let (status, answer) = call(&router, make("short")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(kind(&answer).ends_with("weak-password"), "{answer}");
    assert!(state.auth.account_named("carol").unwrap().is_none());

    let (status, answer) = call(&router, make("the first passphrase")).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let made: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(made["can_log_in"], true, "{answer}");
    assert!(!answer.contains("first passphrase"), "{answer}");
    let login = json!({"user": "carol", "password": "the first passphrase"}).to_string();
    let login = with_body(
        axum::http::Request::builder(),
        "POST",
        "/api/session",
        &login,
    );
    let (status, answer) = call(&router, login).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The answer says since when the account is off and what the switch did, and a change with no switch says nothing of
/// it. Break: read the counts outside the write, or leave them out.
#[tokio::test]
async fn a_switch_says_what_it_did() {
    let (_dir, state, router) = door();
    let bob = town(&state).bob;
    let path = format!("/api/accounts/{bob}");
    let account = state.auth.account(&bob).unwrap().unwrap();
    let session = state::Session {
        id: String::from("of-bob"),
        verifier: String::from("hashed"),
        account: bob.clone(),
        csrf: String::from("forgery"),
        created_at: UnixSeconds::new(now_seconds()),
        expires_at: UnixSeconds::new(now_seconds() + 600),
    };
    let started = state.auth.start_session(&session, &account.mark, None);
    assert!(started.unwrap().is_done());
    let turn = async |body: Value| {
        let (status, answer) = call(
            &router,
            with_body(person(&state.auth), "PATCH", &path, &body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        serde_json::from_str::<Value>(&answer).unwrap()
    };
    let off = turn(json!({"disabled": true})).await;
    assert_eq!(off["sessions_ended"], 1, "{off}");
    assert!(off["disabled_at"].is_i64(), "{off}");
    assert!(off.get("tokens_again").is_none(), "{off}");
    let again = turn(json!({"disabled": true})).await;
    assert!(again.get("sessions_ended").is_none(), "{again}");
    let on = turn(json!({"disabled": false})).await;
    assert_eq!(on["tokens_again"], 0, "{on}");
    assert!(on.get("disabled_at").is_none(), "{on}");
    assert!(on.get("sessions_ended").is_none(), "{on}");
}

/// The body from a text, because a member with a password reads from the text of its body alone.
fn from_text<T: serde::de::DeserializeOwned>(body: &serde_json::Value) -> serde_json::Result<T> {
    serde_json::from_str(&body.to_string())
}

/// No body with a password shows it in its `Debug`. Break: derive one of the three.
#[test]
fn the_debug_of_these_bodies_shows_no_password() {
    let secret = "hunter2-password";
    let proof = json!({"password": secret});
    let bodies = [
        format!(
            "{:?}",
            from_text::<crate::routes::NewAccount>(
                &json!({"name": "a", "role": "admin", "password": secret, "proof": proof})
            )
            .unwrap()
        ),
        format!(
            "{:?}",
            from_text::<crate::routes::NewPassword>(
                &json!({"password": secret, "current": secret, "proof": proof})
            )
            .unwrap()
        ),
        format!(
            "{:?}",
            from_text::<crate::routes::ChangeAccount>(&json!({"proof": proof})).unwrap()
        ),
        format!(
            "{:?}",
            from_text::<crate::routes::NewGroupMember>(&json!({"proof": proof})).unwrap()
        ),
    ];
    for shown in bodies {
        assert!(shown.contains("Proof(..)"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

/// No route gives the word of the host, which would open each write with no proof. The tests of a file come after
/// its code here. Break: name it in a route.
#[test]
fn no_code_of_the_api_gives_the_word_of_the_host() {
    fn walk(directory: &std::path::Path, seen: &mut usize) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                if name != "tests" {
                    walk(&path, seen);
                }
                continue;
            }
            if !name.ends_with(".rs") || name.ends_with("tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = match text
                .find("mod tests {")
                .into_iter()
                .chain(text.find("mod testing {"))
                .min()
            {
                Some(tests) => &text[..tests],
                None => &text,
            };
            assert!(!code.contains("Vouch::Host"), "{}", path.display());
            assert!(!code.contains("Vouch::*"), "{}", path.display());
            *seen += 1;
        }
    }
    let mut seen = 0;
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut seen,
    );
    assert!(seen > 50, "{seen} files");
}
