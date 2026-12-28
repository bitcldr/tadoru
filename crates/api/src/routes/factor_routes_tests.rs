//! New recovery codes and the removal of a second factor: who can call, what a proof needs, what the write asks
//! again, and that no secret goes anywhere but into the one answer.

use std::fmt::Write as _;
use std::sync::mpsc;

use axum::http::request::Builder;
use tadoru_core::totp::LoginCode;

use super::*;
use crate::routes::second_factor::{CODES_ROOM, NewRecoveryCodes};
use crate::routes::tokens::rendered;

/// The two routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Codes,
    Off,
}

const ROUTES: [Route; 2] = [Route::Codes, Route::Off];
const NEW_CODES: Option<state::AccountAction> = Some(state::AccountAction::RecoveryCodes);
const TOTP_OFF: Option<state::AccountAction> = Some(state::AccountAction::FactorOff);
const UNKNOWN: &str = "0000000000000000";

impl Route {
    fn asks(self, builder: Builder, account: &str, body: &str) -> Request<Body> {
        let (method, name) = match self {
            Self::Codes => ("POST", "recovery-codes"),
            Self::Off => ("DELETE", "totp"),
        };
        with_body(
            builder,
            method,
            &format!("/api/accounts/{account}/{name}"),
            body,
        )
    }
}

fn body(password: &str, code: Option<&str>) -> String {
    json!({"proof": proof(password, code)}).to_string()
}

impl Coded {
    /// A request of the tester for the own account.
    fn own_factor(&mut self, route: Route, code: Option<&str>) -> Request<Body> {
        let session = self.sessions.pop().unwrap();
        route.asks(session, &self.tester, &body(PASSWORD, code))
    }

    /// A session of `account`, which ends at `ends`.
    pub(super) fn session_of(&self, account: &str, ends: i64) -> Builder {
        let (presented, whole) = tadoru_core::Presented::generate();
        let mark = self.state.auth.account(account).unwrap().unwrap().mark;
        let session = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: account.to_owned(),
            csrf: String::from("the-forgery-token"),
            created_at: UnixSeconds::new(now_seconds() - 100),
            expires_at: UnixSeconds::new(ends),
        };
        let key = self
            .state
            .seal_key
            .as_ref()
            .and_then(crate::SealKeyNow::get);
        // The tester has a factor, so the session of the tester takes a code of the step before now.
        let first = self.state.auth.factor_on(account).unwrap().map(|_| {
            let code = tadoru_core::totp::LoginCode::parse(&recovery_text()).unwrap();
            let now = UnixSeconds::new(now_seconds());
            match self
                .state
                .auth
                .check_code(account, &code, key.as_deref(), now)
            {
                Ok(Some(state::CodeVerdict::Right(right))) => right,
                other => panic!("{other:?}"),
            }
        });
        let stands = state::LoginStands::new(&mark, first.as_ref());
        let started = self.state.auth.start_session(&session, stands, None);
        assert!(started.unwrap().is_done());
        Request::builder()
            .header("cookie", format!("tadoru_session={}", whole.expose()))
            .header("x-csrf-token", "the-forgery-token")
    }

    /// Whether `text` is a code of the tester that is not used yet.
    pub(super) fn is_good(&self, text: &str) -> bool {
        let key = self
            .state
            .seal_key
            .as_ref()
            .and_then(crate::SealKeyNow::get);
        let code = LoginCode::parse(text).unwrap();
        let now = UnixSeconds::new(now_seconds());
        let verdict = self
            .state
            .auth
            .check_code(&self.tester, &code, key.as_deref(), now);
        matches!(verdict, Ok(Some(state::CodeVerdict::Right(_))))
    }

    /// All that a refusal must leave: the accounts with their marks, the histories, the factor and the codes.
    pub(super) fn kept(&self) -> String {
        format!(
            "{} {:?} {:?}",
            self.all(),
            self.state.auth.second_factor(&self.tester).unwrap(),
            self.state.auth.factor_on(&self.tester).unwrap()
        )
    }

    /// The actions of the history, the newest first.
    fn actions(&self) -> Vec<Option<state::AccountAction>> {
        let changes = self.state.auth.account_changes(1000).unwrap();
        changes.iter().map(|change| change.action).collect()
    }

    async fn read(&self, builder: Builder, path: &str) -> (StatusCode, Value) {
        let request = builder.uri(path).body(Body::empty()).unwrap();
        let (status, text) = self.ask(request).await;
        (status, serde_json::from_str(&text).unwrap())
    }
}

/// The ten codes of an answer.
fn codes_of(answer: &str) -> Vec<String> {
    let answer: Value = serde_json::from_str(answer).unwrap();
    let codes = answer["recovery_codes"].as_array().unwrap();
    let codes: Vec<_> = codes
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    codes
}

/// The codes of the answer are the only ones that work. No session ends, and the history has one row with no
/// value. The same request again, with the same `Idempotency-Key`, shows no code, because its code of the phone is
/// used up. Break: the old codes stay, or an answer is kept for the key.
#[tokio::test]
async fn new_codes_are_shown_once_and_replace_the_old_ones() {
    let mut of = Coded::new();
    let sessions = of.sessions.len();
    let typed = code(0);
    let mut answers = Vec::new();
    for _ in 0..2 {
        let mut request = of.own_factor(Route::Codes, Some(&typed));
        let key = "the-same-key".parse().unwrap();
        request.headers_mut().insert("idempotency-key", key);
        answers.push(of.ask(request).await);
    }
    assert_eq!(answers[0].0, StatusCode::OK, "{answers:?}");
    let codes = codes_of(&answers[0].1);
    assert!(is(&answers[1], NOT_RIGHT.0, NOT_RIGHT.1), "{answers:?}");
    for code in &codes {
        assert!(of.is_good(code), "{code}");
        assert!(!answers[1].1.contains(code.as_str()));
    }
    assert!(!of.is_good(&recovery_text()));
    assert_eq!(of.actions()[0], NEW_CODES);
    assert_eq!(
        of.actions().iter().filter(|one| **one == NEW_CODES).count(),
        1
    );
    assert_eq!(of.state.auth.account_changes(1).unwrap()[0].detail, None);

    assert_eq!(of.sessions.len(), sessions - 2);
    let asks = of.sessions.pop().unwrap();
    let (status, session) = of.read(asks, "/api/session").await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["recovery_codes_left"], 10);
}

/// The own removal takes the factor and the codes away, keeps the session that asks and ends the others. It works
/// with a code of the phone and with a recovery code. After it, the password alone logs in, and the routes say that
/// no factor is on. Break: the removal keeps no session, or the codes stay.
#[tokio::test]
async fn the_own_removal_keeps_the_session_that_asks() {
    for typed in [code(0), recovery_text()] {
        let mut of = Coded::new();
        let mut kept = of.sessions.pop().unwrap();
        let headers = kept.headers_mut().unwrap().clone();
        let again = || {
            let mut again = Request::builder();
            *again.headers_mut().unwrap() = headers.clone();
            again
        };
        let request = Route::Off.asks(kept, &of.tester, &body(PASSWORD, Some(&typed)));
        let answer = of.ask(request).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        assert_eq!(answer.1, r#"{"sessions_ended":19}"#);
        assert_eq!(of.actions()[0], TOTP_OFF);

        let (status, session) = of.read(again(), "/api/session").await;
        assert_eq!(status, StatusCode::OK, "{session}");
        for field in ["second_factor_since", "recovery_codes_left"] {
            assert_eq!(session.get(field), None, "{session}");
        }
        let asks = of.sessions.pop().unwrap();
        let (status, _) = of.read(asks, "/api/session").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let answer = of.ask(Coded::login(PASSWORD, None)).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");

        let before = of.kept();
        for route in ROUTES {
            let request = route.asks(again(), &of.tester, &body(PASSWORD, Some(&code(0))));
            let answer = of.ask(request).await;
            assert!(
                is(&answer, StatusCode::CONFLICT, "factor-off"),
                "{answer:?}"
            );
        }
        assert_eq!(of.kept(), before);
    }
}

/// An administrator takes the factor of another account away with the own proof, and every session of that account
/// ends. The API tokens stay. Break: the proof is the one of the other account, or a session stays.
#[tokio::test]
async fn an_administrator_takes_the_factor_of_another_account() {
    let mut of = Coded::new();
    let bob = of.before.bob.clone();
    let theirs: Vec<_> = (0..2)
        .map(|_| of.session_of(&bob, now_seconds() + 600))
        .collect();
    state::auth::testing::put_closed_factor(&of.state.auth, &bob, Some(UnixSeconds::new(7)))
        .unwrap();
    let tokens = of.state.auth.tokens().unwrap().len();
    let (_, listed) = of.read(signed(), "/api/accounts").await;
    let since = |listed: &Value, id: &str| {
        let rows = listed.as_array().unwrap();
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        row.get("second_factor_since").cloned()
    };
    assert_eq!(since(&listed, &bob), Some(json!(7)));
    assert_eq!(since(&listed, &of.tester), Some(json!(100)));

    let session = of.sessions.pop().unwrap();
    let request = Route::Off.asks(session, &bob, &body(PASSWORD, Some(&code(0))));
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!(answer.1, r#"{"sessions_ended":2}"#);
    for session in theirs {
        let (status, _) = of.read(session, "/api/session").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (_, listed) = of.read(signed(), "/api/accounts").await;
    assert_eq!(since(&listed, &bob), None);
    assert_eq!(since(&listed, &of.tester), Some(json!(100)));
    assert_eq!(of.state.auth.tokens().unwrap().len(), tokens);
    let row = &of.state.auth.account_changes(1).unwrap()[0];
    assert_eq!(
        (row.actor.as_str(), row.account.as_str()),
        (of.tester.as_str(), bob.as_str())
    );
}

/// Who gets how far, with the right password and the right code of the caller. A caller who is no administrator gets
/// one answer for another account with a factor and for an id that is not there. An administrator makes no codes for
/// another account. None of them changes anything. Break: look at the account before the right.
#[tokio::test]
async fn only_the_person_and_an_administrator_get_through() {
    let mut of = Coded::new();
    let (bob, tester) = (of.before.bob.clone(), of.tester.clone());
    let verifier = crate::testing::verifier();
    let by = Acting::cli("test", "test");
    let now = UnixSeconds::new(now_seconds());
    let set = of
        .state
        .auth
        .set_password(&bob, verifier, None, state::Vouch::Host, &by, now);
    assert!(matches!(set, Ok(state::Replaced::Applied { .. })));
    let ended = of.session_of(&bob, now_seconds() - 1);
    let theirs: Vec<_> = (0..4)
        .map(|_| of.session_of(&bob, now_seconds() + 600))
        .collect();
    let before = of.kept();

    let own = body(PASSWORD, Some(&code(0)));
    for route in ROUTES {
        let answer = of.ask(route.asks(Request::builder(), &tester, &own)).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{route:?} {answer:?}");
    }
    let answer = of.ask(Route::Off.asks(ended, &bob, &own)).await;
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{answer:?}");

    let mut theirs = theirs.into_iter();
    for route in ROUTES {
        let mut answers = Vec::new();
        for account in [tester.as_str(), UNKNOWN] {
            let request = route.asks(theirs.next().unwrap(), account, &body(PASSWORD, None));
            answers.push(of.ask(request).await);
        }
        assert!(
            is(&answers[0], StatusCode::FORBIDDEN, "forbidden"),
            "{answers:?}"
        );
        assert_eq!(answers[0], answers[1], "{route:?}");
    }

    let mut answers = Vec::new();
    for (route, account) in [
        (Route::Codes, bob.as_str()),
        (Route::Codes, UNKNOWN),
        (Route::Off, bob.as_str()),
        (Route::Off, UNKNOWN),
    ] {
        let session = of.sessions.pop().unwrap();
        answers.push(of.ask(route.asks(session, account, &own)).await);
    }
    assert!(
        is(&answers[0], StatusCode::FORBIDDEN, "forbidden"),
        "{answers:?}"
    );
    assert_eq!(answers[0], answers[1]);
    assert!(
        is(&answers[2], StatusCode::CONFLICT, "factor-off"),
        "{answers:?}"
    );
    assert!(
        is(&answers[3], StatusCode::NOT_FOUND, "not-found"),
        "{answers:?}"
    );
    assert_eq!(of.kept(), before);
    assert_eq!((of.failures(), of.charged()), (0, 0));
}

/// Each proof that is not enough: its answer, what it counts, and that everything stays. A recovery code makes no new
/// codes, and is refused before the hash, so it counts nowhere and still works.
/// Break: refuse the recovery code after the judge.
#[tokio::test]
async fn a_proof_that_is_not_enough_changes_nothing() {
    let recovery = recovery_text();
    let wrong = wrong_code();
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    let cases = [
        (String::new(), StatusCode::FORBIDDEN, "proof-needed", (0, 0)),
        (
            String::from("{}"),
            StatusCode::FORBIDDEN,
            "proof-needed",
            (0, 0),
        ),
        (
            json!({"proof": proof(PASSWORD, None), "account": UNKNOWN}).to_string(),
            unprocessable,
            "unreadable-body",
            (0, 0),
        ),
        (
            body(WRONG, Some(&code(0))),
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            (1, 0),
        ),
        (body(PASSWORD, None), NEEDED.0, NEEDED.1, (0, 0)),
        (
            body(PASSWORD, Some(&wrong)),
            NOT_RIGHT.0,
            NOT_RIGHT.1,
            (0, 1),
        ),
        (
            body(PASSWORD, Some("no code")),
            unprocessable,
            "invalid-code",
            (0, 0),
        ),
        (
            body(PASSWORD, Some(&recovery)),
            unprocessable,
            "recovery-code-not-taken",
            (0, 0),
        ),
        (
            body(WRONG, Some(&recovery)),
            unprocessable,
            "recovery-code-not-taken",
            (0, 0),
        ),
    ];
    for route in ROUTES {
        for (text, status, name, counts) in &cases {
            // The removal takes a recovery code.
            if route == Route::Off && *name == "recovery-code-not-taken" {
                continue;
            }
            let mut of = Coded::new();
            let before = of.kept();
            let session = of.sessions.pop().unwrap();
            let answer = of.ask(route.asks(session, &of.tester, text)).await;
            assert!(is(&answer, *status, name), "{route:?} {text}: {answer:?}");
            assert_eq!(of.kept(), before, "{route:?} {text}");
            assert_eq!((of.failures(), of.charged()), *counts, "{route:?} {text}");
            assert!(of.is_good(&recovery), "{route:?} {text}");
            let field = !matches!(*name, "unreadable-body");
            assert_eq!(setting(&answer.1).is_some(), field, "{answer:?}");
        }
    }
}

/// After 10 wrong codes the two routes take no code of the phone. The words for new codes promise no recovery code,
/// and the removal with one still works, so a guesser locks nobody out. A clock that is wrong gives words by the
/// same rule. Break: one text for all routes.
#[tokio::test]
async fn too_many_wrong_codes_leave_the_removal_open() {
    let mut of = Coded::new();
    for route in [Route::Codes, Route::Off].into_iter().cycle().take(10) {
        let request = of.own_factor(route, Some(&wrong_code()));
        let answer = of.ask(request).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
    }
    let promise = "A recovery code works";
    for route in ROUTES {
        let request = of.own_factor(route, Some(&code(0)));
        let answer = of.ask(request).await;
        assert!(is(&answer, FULL.0, FULL.1), "{route:?} {answer:?}");
        assert_eq!(
            answer.1.contains(promise),
            route == Route::Off,
            "{answer:?}"
        );
        let answer = of.own_factor(route, None);
        let answer = of.ask(answer).await;
        assert!(is(&answer, NEEDED.0, NEEDED.1), "{answer:?}");
        assert_eq!(answer.1.contains("or a recovery code"), route == Route::Off);
    }
    let request = of.own_factor(Route::Off, Some(&recovery_text()));
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");

    let mut of = Coded::new();
    let later = SystemTime::now() + Duration::from_secs(10 * 24 * 60 * 60);
    let gate = tadoru_core::ClockGate::new(later, Instant::now(), Duration::from_secs(60));
    of.state.clock = Some(Arc::new(gate));
    of.router = crate::testing::router(of.state.clone(), crate::Door::Socket);
    for route in ROUTES {
        let request = of.own_factor(route, Some(&code(0)));
        let answer = of.ask(request).await;
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, status, "clock-wrong"), "{answer:?}");
        assert_eq!(
            answer.1.contains(promise),
            route == Route::Off,
            "{answer:?}"
        );
    }
}

/// A write that fails at its last step answers 500 and changes nothing: the old codes work, the code of the phone is
/// not used up, and nothing counts. Break: a write for each step.
#[tokio::test]
async fn a_write_that_fails_in_the_middle_changes_nothing() {
    for route in ROUTES {
        let mut of = Coded::new();
        let root = of._dir.path().join("state");
        hooks::after_the_judge(&of.tester, move |_| {
            state::auth::testing::break_table(&root, "account_changes").unwrap();
        });
        let (mark, typed) = (of.mark(), code(0));
        let request = of.own_factor(route, Some(&typed));
        let answer = of.ask(request).await;
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        assert!(is(&answer, status, "storage"), "{route:?} {answer:?}");
        assert!(
            of.is_good(&recovery_text()) && of.is_good(&typed),
            "{route:?}"
        );
        let factor = of.state.auth.factor_on(&of.tester).unwrap().unwrap();
        assert_eq!(factor.recovery_codes_left, 1, "{route:?}");
        assert!(of.mark() == mark, "{route:?}");
        assert_eq!((of.failures(), of.charged()), (0, 0), "{route:?}");
        let asks = of.sessions.pop().unwrap();
        let (status, _) = of.read(asks, "/api/session").await;
        assert_eq!(status, StatusCode::OK, "a session ended");
    }
}

/// What the proof stood on goes between the check and the write: the factor, the session, and for another account the
/// right of the administrator. Each is 401, with no guess in the count, and the write does nothing. Where a login used
/// the code up in between, the answer is the one of a wrong code. A code of the phone counts once as a wrong code, and
/// a recovery code once as a failed login. Breaks, each alone: the handler decides alone, a used code counts nothing.
#[tokio::test]
async fn the_write_asks_for_the_proof_again() {
    #[derive(Debug, Clone, Copy)]
    enum Gone {
        Factor,
        Sessions,
        Right,
        PhoneCode,
        RecoveryCode,
    }
    for (route, gone) in [
        (Route::Codes, Gone::PhoneCode),
        (Route::Off, Gone::PhoneCode),
        (Route::Off, Gone::RecoveryCode),
        (Route::Codes, Gone::Factor),
        (Route::Codes, Gone::Sessions),
        (Route::Off, Gone::Factor),
        (Route::Off, Gone::Sessions),
        (Route::Off, Gone::Right),
    ] {
        let mut of = Coded::new();
        let (bob, tester) = (of.before.bob.clone(), of.tester.clone());
        state::auth::testing::put_closed_factor(&of.state.auth, &bob, Some(UnixSeconds::new(7)))
            .unwrap();
        let typed = match gone {
            Gone::RecoveryCode => recovery_text(),
            _ => code(0),
        };
        let (mark, text) = (of.mark(), typed.clone());
        let key = of.state.seal_key.as_ref().and_then(crate::SealKeyNow::get);
        hooks::after_the_judge(&of.tester, move |store| {
            let by = Acting::cli("test", "test");
            let now = UnixSeconds::new(now_seconds());
            match gone {
                Gone::PhoneCode | Gone::RecoveryCode => {
                    let first = LoginCode::parse(&text).unwrap();
                    let first = store.check_code(&tester, &first, key.as_deref(), now);
                    let Ok(Some(state::CodeVerdict::Right(first))) = first else {
                        panic!("{first:?}");
                    };
                    let session = state::Session {
                        id: String::from("first"),
                        verifier: String::from("first"),
                        account: tester.clone(),
                        csrf: String::from("first"),
                        created_at: now,
                        expires_at: UnixSeconds::new(now.value() + 100),
                    };
                    let stands = state::LoginStands::new(&mark, Some(&first));
                    assert!(
                        store
                            .start_session(&session, stands, None)
                            .unwrap()
                            .is_done()
                    );
                }
                Gone::Factor => drop(store.remove_factor(&tester, &by, now).unwrap()),
                Gone::Sessions => drop(store.forget_every_session().unwrap()),
                Gone::Right => {
                    let admin = Some(crate::testing::verifier());
                    let host = state::Vouch::Host;
                    let made =
                        store.create_account("boss", Role::Admin, None, admin, host, &by, now);
                    made.unwrap().unwrap();
                    let change = state::Change {
                        role: Some(Role::Viewer),
                        ..state::Change::default()
                    };
                    let changed = store.change_account(&tester, &change, host, &by, now);
                    assert!(matches!(changed.unwrap(), state::Changed::Applied { .. }));
                }
            }
        });
        let account = match gone {
            Gone::Right => bob.clone(),
            _ => of.tester.clone(),
        };
        let session = of.sessions.pop().unwrap();
        let request = route.asks(session, &account, &body(PASSWORD, Some(&typed)));
        let answer = of.ask(request).await;
        let (name, counts) = match gone {
            Gone::PhoneCode => ("code-wrong", (0, 1)),
            Gone::RecoveryCode => ("code-wrong", (1, 0)),
            _ => ("unauthenticated", (0, 0)),
        };
        assert!(
            is(&answer, StatusCode::UNAUTHORIZED, name),
            "{route:?} {gone:?} {answer:?}"
        );
        assert_eq!((of.failures(), of.charged()), counts, "{route:?} {gone:?}");
        if !matches!(gone, Gone::Factor) {
            let own = of.state.auth.factor_on(&of.tester).unwrap();
            assert!(own.is_some(), "{route:?} {gone:?}");
        }
        assert!(!of.actions().contains(&NEW_CODES), "{route:?} {gone:?}");
        let removed = of.actions().iter().filter(|one| **one == TOTP_OFF).count();
        assert_eq!(
            removed,
            usize::from(matches!(gone, Gone::Factor)),
            "{route:?} {gone:?}"
        );
        let theirs = of.state.auth.factor_on(&bob).unwrap();
        assert!(theirs.is_some(), "{route:?} {gone:?}");
    }
}

/// The time of the request ends before the write begins: once at the judge, and once where the task of the write waits
/// for its thread. Nothing changes, though the work goes on after the answer. The second one has started, so its answer
/// says that the outcome is not known. Break: the task of the write does not look at the bound.
#[tokio::test]
async fn a_request_whose_time_is_over_writes_nothing() {
    for route in ROUTES {
        for stalled in [false, true] {
            let mut of = Coded::new();
            of.reads_on_threads(Duration::from_secs(60));
            let before = of.kept();
            let idle = Arc::strong_count(&of.state.auth);
            let (started, reached) = mpsc::channel();
            let (release, released) = mpsc::channel();
            // The next task that keeps the charge of its request waits, on the thread of the test alone.
            let stall_next = |started, release| {
                let stall = crate::zone_records::Stall { started, release };
                crate::routes::HELD_STALL.with(|cell| cell.set(Some(stall)));
            };
            let long = Duration::from_secs(20);
            let write_stalls = if stalled {
                Some((started, released))
            } else {
                hooks::after_the_judge(&of.tester, move |_| {
                    started.send(()).unwrap();
                    released.recv().unwrap();
                });
                None
            };
            let (hashes, hash_reached) = mpsc::channel();
            let (hash, hash_released) = mpsc::channel();
            stall_next(hashes, hash_released);
            let request = of.own_factor(route, Some(&code(0)));
            let asked = of.send(request);
            // The hash of the password is the first of these tasks, and the write is the second.
            let is_there = crate::testing::within(long, || hash_reached.try_recv().is_ok());
            assert!(is_there.await, "the hash was not reached");
            if let Some((started, released)) = write_stalls {
                stall_next(started, released);
            }
            hash.send(()).unwrap();
            let is_there = crate::testing::within(long, || reached.try_recv().is_ok());
            assert!(is_there.await, "the write was not reached");
            tokio::time::pause();
            tokio::time::advance(crate::REQUEST_TIMEOUT + Duration::from_secs(1)).await;
            tokio::time::resume();
            let answer = asked.await.unwrap();
            assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
            if stalled {
                assert!(kind(&answer.1).ends_with("still-writing"), "{answer:?}");
            } else {
                assert_eq!(answer.1, "", "{answer:?}");
            }
            release.send(()).unwrap();
            // The work of the request holds the store until its end.
            let ended = crate::testing::within(long, || Arc::strong_count(&of.state.auth) == idle);
            assert!(ended.await, "{route:?} {stalled}");
            assert_eq!(of.kept(), before, "{route:?} {stalled}");
            assert_eq!((of.failures(), of.charged()), (0, 0), "{route:?} {stalled}");
        }
    }
}

/// A client that goes away while the write runs leaves a whole change: the codes are new or the factor is off, and the
/// good code cleared the wrong ones since the last good one. Break: the request settles the code.
#[tokio::test]
async fn a_client_that_goes_away_leaves_a_whole_change() {
    for route in ROUTES {
        let mut of = Coded::new();
        of.reads_on_threads(Duration::from_secs(30));
        of.wrong_yesterday(10);
        let root = of._dir.path().join("state");
        let (hold, held) = mpsc::channel();
        hooks::after_the_judge(&of.tester, move |_| {
            hold.send(state::auth::testing::hold_writes(&root).unwrap())
                .unwrap();
        });
        let request = of.own_factor(route, Some(&code(0)));
        let asked = of.send(request);
        let long = Duration::from_secs(10);
        let writes = std::cell::RefCell::new(None);
        let writes_held = crate::testing::within(long, || {
            let mut writes = writes.borrow_mut();
            *writes = writes.take().or_else(|| held.try_recv().ok());
            writes.is_some()
        });
        assert!(writes_held.await);
        let begun = crate::testing::within(long, || {
            (0..20).all(|_| {
                std::thread::sleep(Duration::from_millis(1));
                state::auth::testing::busy(&of.state.auth)
            })
        });
        assert!(begun.await, "the write did not begin");
        asked.abort();
        assert!(asked.await.unwrap_err().is_cancelled());
        drop(writes);
        let settled = crate::testing::within(long, || of.wrong_codes().is_empty());
        assert!(settled.await, "{route:?}");
        let left = of.state.auth.factor_on(&of.tester).unwrap();
        let left = left.map(|factor| factor.recovery_codes_left);
        assert_eq!(left, (route == Route::Codes).then_some(10), "{route:?}");
    }
}

/// Both routes with a wrong password, a code of the phone, a recovery code and no proof, and at the end with a new
/// code: the answers in this order. The first one has the new codes.
async fn each_ask(typed: &str) -> (Coded, Vec<String>) {
    let mut of = Coded::new();
    let tester = of.tester.clone();
    let mut asked = vec![(Route::Codes, body(PASSWORD, Some(typed)))];
    for route in ROUTES {
        asked.push((route, body(WRONG, Some(typed))));
        asked.push((route, body(PASSWORD, Some(typed))));
        asked.push((route, body(PASSWORD, Some(&recovery_text()))));
        asked.push((route, String::from("{}")));
    }
    let mut answers = Vec::new();
    for (route, body) in asked {
        let request = route.asks(of.sessions.pop().unwrap(), &tester, &body);
        let answer = of.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.headers()["cache-control"], "no-store", "{route:?}");
        let whole = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
        answers.push(String::from_utf8(whole.unwrap().to_vec()).unwrap());
    }
    let new = codes_of(&answers[0]);
    let request = of.own_factor(Route::Off, Some(&new[0]));
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    answers.push(answer.1);
    (of, answers)
}

/// The password, the codes that came and the codes that went out are in no line of the log at the finest level, in
/// no row, in no other answer and in no file of the state, and no `Debug` form shows them. Every answer says
/// `no-store`. Breaks, each alone: one line with the body, one line with a new code from the thread of the write.
#[test]
fn no_secret_leaves_but_in_its_answer() {
    let typed = code(0);
    let mut done = None;
    let log = crate::node_secrets::tests::traced(false, || async {
        done = Some(each_ask(&typed).await);
    });
    let (of, mut answers) = done.unwrap();
    let new = codes_of(&answers[0]);

    let mut seen = log.clone();
    assert!(seen.contains("new recovery codes took the place"), "{seen}");
    assert!(seen.contains("a second factor was taken away"), "{seen}");
    answers.drain(1..).for_each(|answer| seen.push_str(&answer));
    seen.push_str(&of.kept());
    let shown = NewRecoveryCodes {
        recovery_codes: state::RecoveryCodes::generate().unwrap(),
    };
    let asked: crate::routes::ProofAlone =
        serde_json::from_str(&body(PASSWORD, Some(&typed))).unwrap();
    write!(seen, "{shown:?} {asked:?}").unwrap();
    let mut files = 0;
    let mut folders = vec![of._dir.path().to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if let Ok(octets) = std::fs::read(&path) {
                files += 1;
                seen.push_str(&String::from_utf8_lossy(&octets));
            }
        }
    }
    assert!(files > 1, "the state file and its log");
    let own = shown
        .recovery_codes
        .texts()
        .map(|text| text.expose().to_owned());
    let secrets = new.into_iter().chain(own);
    let secrets = secrets.chain([PASSWORD, WRONG, recovery_text().as_str()].map(str::to_owned));
    for secret in secrets {
        assert!(!seen.contains(&secret), "{secret} is there");
        let bare = secret.replace('-', "");
        assert!(!seen.contains(&bare), "{secret} is there with no sign");
    }
    // Six digits can stand in a file by chance, so the code of the phone is looked for in the text alone.
    assert!(!log.contains(&typed), "{log}");
}

/// The session says since when the factor is on, and how many codes are left. A seed that waits for its first code is
/// no factor there and in the list. Where the store does not say, the session answers 500 and never that none is on.
/// Break: an error reads as no factor.
#[tokio::test]
async fn the_reads_say_since_when_a_factor_is_on() {
    let mut of = Coded::new();
    let asks = of.sessions.pop().unwrap();
    let (status, session) = of.read(asks, "/api/session").await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["second_factor_since"], 100);
    assert_eq!(session["recovery_codes_left"], 1);
    let answer = of.ask(Coded::login(PASSWORD, Some(&code(0)))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let login: Value = serde_json::from_str(&answer.1).unwrap();
    assert_eq!(login["second_factor_since"], 100);

    let session = of.sessions.pop().unwrap();
    let root = of._dir.path().join("state");
    state::auth::testing::put_closed_factor(&of.state.auth, &of.tester, None).unwrap();
    let headers = session.headers_ref().unwrap().clone();
    let again = || {
        let mut again = Request::builder();
        *again.headers_mut().unwrap() = headers.clone();
        again
    };
    let (status, waits) = of.read(again(), "/api/session").await;
    assert_eq!(status, StatusCode::OK, "{waits}");
    assert_eq!(waits.get("second_factor_since"), None, "{waits}");
    let (_, listed) = of.read(signed(), "/api/accounts").await;
    assert!(
        !listed.to_string().contains("second_factor_since"),
        "{listed}"
    );

    state::auth::testing::break_table(&root, "second_factors").unwrap();
    for (builder, path) in [(again(), "/api/session"), (signed(), "/api/accounts")] {
        let (status, answer) = of.read(builder, path).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
    }
}

/// A person whose phone is lost gets through with the longest password that a login takes with a code of the phone,
/// though a recovery code is longer. Break: the removal has the room of a login.
#[tokio::test]
async fn the_longest_password_and_a_recovery_code_take_the_factor_away() {
    let of = Coded::new();
    let login =
        |password: &str| json!({"user": "a", "password": password, "code": "123456"}).to_string();
    let password = "p".repeat(crate::guard::SMALL_BODY - login("").len());
    let hash = tadoru_core::hash_password(&tadoru_core::Secret::new(password.clone())).unwrap();
    let by = Acting::cli("test", "test");
    let now = UnixSeconds::new(now_seconds());
    let host = state::Vouch::Host;
    let set = of
        .state
        .auth
        .set_password(&of.tester, &hash, None, host, &by, now);
    assert!(matches!(set, Ok(state::Replaced::Applied { .. })));
    // The new session uses the first recovery code up.
    let session = of.session_of(&of.tester, now_seconds() + 600);
    let second = RecoveryCode::new([6; RecoveryCode::LEN]);
    state::auth::testing::put_recovery_code(&of.state.auth, &of.tester, &second).unwrap();
    let asks = body(&password, Some(second.text().expose()));
    assert!(asks.len() > crate::guard::SMALL_BODY, "{}", asks.len());
    let answer = of.ask(Route::Off.asks(session, &of.tester, &asks)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!(of.state.auth.factor_on(&of.tester).unwrap(), None);
}

/// The answer with ten codes has the room that it needs, so its buffer never grows and no copy stays. One that does
/// not fit gives no text. Break: a smaller room.
#[test]
fn the_answer_with_ten_codes_fits_its_room() {
    let new = NewRecoveryCodes {
        recovery_codes: state::RecoveryCodes::generate().unwrap(),
    };
    let text = rendered(&new, CODES_ROOM).unwrap();
    assert_eq!(codes_of(std::str::from_utf8(&text).unwrap()).len(), 10);
    assert!(rendered(&new, text.len() / 2).is_none());
}

#[path = "enrollment_tests.rs"]
mod enrollment;
