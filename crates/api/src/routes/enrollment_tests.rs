//! The two steps that turn a second factor on: which seed the first code turns on, what the session gets, what each
//! refusal leaves, and that the seed and the codes go nowhere but into the one answer.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc as channel;

use super::*;
use crate::node_secrets::{NoSealingKey, SealingAsk, SecretAsk, SecretControl};
use crate::routes::enrollment::{SEED_ROOM, TURNED_ON_ROOM};
use crate::routes::{Enrollment, FactorTurnedOn, FirstCode};

const TOTP_ON: Option<state::AccountAction> = Some(state::AccountAction::FactorOn);
const REPLACED: (StatusCode, &str) = (StatusCode::CONFLICT, "enrollment-replaced");

/// A tester with no factor, on a server whose secret task gives the key.
fn enrolling() -> Coded {
    let mut of = Coded::made(true, false);
    keys(&mut of, None);
    of
}

/// From now on the secret task of the server gives the key, or answers as `refusal` says. How often it was asked.
fn keys(of: &mut Coded, refusal: Option<NoSealingKey>) -> Arc<AtomicUsize> {
    let (control, mut asks) = SecretControl::channel();
    of.state.node_secrets = Some(control);
    of.reads_on_threads(Duration::from_secs(60));
    let key = of.seal_key();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let SecretAsk::Sealing(SealingAsk { reply, permit }) = ask else {
                panic!("{ask:?}");
            };
            count.fetch_add(1, Ordering::SeqCst);
            drop(permit);
            let answer =
                refusal.map_or_else(|| Ok(state::SealingKey::of_durable(Arc::clone(&key))), Err);
            let _ = reply.send(answer);
        }
    });
    asked
}

/// A tester with no factor, and the asks of its server.
fn asking() -> (Coded, channel::Receiver<SecretAsk>) {
    let mut of = Coded::made(true, false);
    let (control, asks) = SecretControl::channel();
    of.state.node_secrets = Some(control);
    of.reads_on_threads(Duration::from_secs(60));
    (of, asks)
}

/// One session that a test uses more than once.
struct Person(axum::http::HeaderMap);

impl Person {
    fn asks(&self) -> Builder {
        let mut builder = Request::builder();
        *builder.headers_mut().unwrap() = self.0.clone();
        builder
    }
}

/// A seed as the person got it.
struct Shown {
    id: String,
    seed: TotpSeed,
    base32: String,
    link: String,
    expires_at: i64,
}

impl Shown {
    fn of(answer: &str) -> Self {
        let answer: Value = serde_json::from_str(answer).unwrap();
        let text = |field: &str| answer[field].as_str().unwrap().to_owned();
        let base32 = text("secret");
        Self {
            id: text("enrollment"),
            seed: TotpSeed::new(octets(&base32)),
            base32,
            link: text("link"),
            expires_at: answer["expires_at"].as_i64().unwrap(),
        }
    }

    /// The code that the phone shows `ahead` steps from now.
    fn code(&self, ahead: u64) -> String {
        let now = TotpStep::at(UnixSeconds::new(now_seconds())).unwrap();
        let step = TotpStep::new(now.value() + ahead);
        self.seed.code_at(step).text().expose().to_owned()
    }

    /// Six digits that are no code of this seed near now.
    fn wrong(&self) -> String {
        let now = TotpStep::at(UnixSeconds::new(now_seconds())).unwrap();
        let near: Vec<_> = (now.value() - 1..now.value() + 4)
            .map(|step| self.seed.code_at(TotpStep::new(step)).text())
            .collect();
        (0..9)
            .map(|n| format!("{n:06}"))
            .find(|code| near.iter().all(|one| one.expose() != code))
            .unwrap()
    }
}

/// The 20 octets of 32 characters of base32, as an app reads them.
fn octets(base32: &str) -> [u8; TotpSeed::LEN] {
    let signs = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: String = base32
        .bytes()
        .map(|sign| signs.iter().position(|one| *one == sign).unwrap())
        .map(|value| format!("{value:05b}"))
        .collect();
    let octets: Vec<_> = bits
        .as_bytes()
        .chunks(8)
        .map(|eight| u8::from_str_radix(std::str::from_utf8(eight).unwrap(), 2).unwrap())
        .collect();
    octets.try_into().unwrap()
}

fn first(id: &str, code: &str) -> String {
    json!({"enrollment": id, "code": code}).to_string()
}

impl Coded {
    fn seal_key(&self) -> Arc<state::SealKey> {
        let key = self.state.seal_key.as_ref().unwrap();
        key.get().unwrap()
    }

    fn person(&mut self) -> Person {
        let session = self.sessions.pop().unwrap();
        Person(session.headers_ref().unwrap().clone())
    }

    /// The first step for the account `account`.
    fn begins(&self, builder: Builder, account: &str, body: &str) -> Request<Body> {
        with_body(
            builder,
            "POST",
            &format!("/api/accounts/{account}/totp"),
            body,
        )
    }

    /// The second step for the account `account`.
    fn confirms(&self, builder: Builder, account: &str, body: &str) -> Request<Body> {
        with_body(
            builder,
            "PUT",
            &format!("/api/accounts/{account}/totp"),
            body,
        )
    }

    /// A seed of the tester that waits.
    async fn waits(&self, person: &Person) -> Shown {
        let request = self.begins(person.asks(), &self.tester, &body(PASSWORD, None));
        let answer = self.ask(request).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        Shown::of(&answer.1)
    }

    /// All that a refused confirmation must leave.
    fn off(&self) -> String {
        let sessions = self
            .state
            .auth
            .sessions(None, UnixSeconds::new(now_seconds()));
        format!("{} {}", self.kept(), sessions.unwrap().len())
    }
}

/// A request passed its check with the cookie of a session, and the enrollment of the same session is committed before
/// its write. The write does nothing, and the answer is 401. With no enrollment in between the same request does its
/// work. Break: the write asks for the id of the session alone.
#[test]
fn a_write_that_waited_through_the_enrollment_does_nothing() {
    // One blocking thread, which the test holds. So the write waits, and the reads of the check run at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    for (way, enrolls) in [0, 1, 2]
        .into_iter()
        .flat_map(|way| [(way, false), (way, true)])
    {
        runtime.block_on(async {
            let mut of = enrolling();
            let person = of.person();
            let shown = of.waits(&person).await;
            let auth = Arc::clone(&of.state.auth);
            let token = auth.tokens().unwrap()[0].id.clone();
            let (method, path, body, first) = [
                ("DELETE", format!("/api/tokens/{token}"), "", 2),
                ("DELETE", format!("/api/accounts/{}", of.before.bob), "", 2),
                (
                    "POST",
                    String::from("/api/account-groups"),
                    r#"{"name": "new", "role": "viewer"}"#,
                    1,
                ),
            ]
            .into_iter()
            .nth(way)
            .unwrap();
            let name = format!("{method} {path}, {enrolls}");

            of.state.auth_reads = Arc::new(crate::auth::Reads::inline());
            of.router = crate::testing::router(of.state.clone(), crate::Door::Socket);
            let (let_go, held) = std::sync::mpsc::channel::<()>();
            let thread = tokio::task::spawn_blocking(move || held.recv());
            let asked = of.send(with_body(person.asks(), method, &path, body));
            let reads = || of.state.auth_reads.started.load(Ordering::SeqCst);
            let bound = Duration::from_secs(10);
            assert!(
                crate::testing::within(bound, || reads() >= first).await,
                "{name}"
            );
            assert!(!asked.is_finished(), "{name}");
            if enrolls {
                of.enrolls(&person, &shown);
            }
            let before = super::ways::image(&of.state);
            let_go.send(()).unwrap();
            let (status, answer) = asked.await.unwrap();
            let is_there = auth.token(&token).unwrap().is_some();
            match enrolls {
                true => {
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {answer}");
                    assert_eq!(super::ways::image(&of.state), before, "{name}");
                    assert!(is_there, "{name}");
                }
                false => {
                    assert!(status.is_success(), "{name}: {status} {answer}");
                    assert_ne!(super::ways::image(&of.state), before, "{name}");
                }
            }
            thread.await.unwrap().unwrap();
        });
    }
}

impl Coded {
    /// The write of the second step for the session of `person`, with the first code of `shown`, on this thread.
    fn enrolls(&self, person: &Person, shown: &Shown) {
        let auth = &self.state.auth;
        let now = UnixSeconds::new(now_seconds());
        let account = auth.account(&self.tester).unwrap().unwrap();
        let id = state::FactorId::parse(&shown.id).unwrap();
        let state::SeedWaiting::Waits(seed) = auth.waiting_seed(&account.id, &id, now).unwrap()
        else {
            panic!("the seed does not wait");
        };
        let code = tadoru_core::totp::LoginCode::parse(&shown.code(0));
        let Some(tadoru_core::totp::LoginCode::Totp(code)) = code else {
            panic!("no code of a phone");
        };
        let checked = seed
            .check(&code, Some(&self.seal_key()), now)
            .unwrap()
            .unwrap();
        let cookie = person.0["cookie"].to_str().unwrap();
        let (_, value) = cookie.split_once('=').unwrap();
        let session = auth
            .session(value.split_once('.').unwrap().0)
            .unwrap()
            .unwrap();
        let codes = state::RecoveryCodes::generate().unwrap();
        let confirming = state::Confirming {
            session: &session,
            mark: &account.mark,
            verifier: "the verifier of a new cookie",
            csrf: "a new forgery token",
            codes,
        };
        let by = tadoru_core::Acting::cli("test", "test");
        let on = auth.confirm_factor(&checked, confirming, &by, || now);
        assert!(
            matches!(on, Ok(state::FactorConfirmed::On { .. })),
            "{on:?}"
        );
    }
}

/// The way of a person: a seed, its first code, ten codes and a new cookie. Until the first code the login does not
/// change. After it, the old cookie, the old forgery token, the other sessions and a login with no code open nothing.
/// The session keeps its id and its end, and the API tokens stay.
/// Breaks, each alone: the old verifier stays, the answer has the old forgery token, the end starts again.
#[tokio::test]
async fn the_first_code_turns_the_factor_on() {
    let mut of = enrolling();
    let (person, other) = (of.person(), of.person());
    let tokens = of.state.auth.tokens().unwrap().len();
    let sessions = of.sessions.len() + 1;
    let (_, before) = of.read(person.asks(), "/api/session").await;
    let asked = now_seconds();
    let shown = of.waits(&person).await;
    assert!((asked + 600..=now_seconds() + 600).contains(&shown.expires_at));
    assert_eq!(shown.link, shown.seed.link("tester").expose());
    assert!(!of.actions().contains(&TOTP_ON));
    let login = of.ask(Coded::login(PASSWORD, None)).await;
    assert_eq!(login.0, StatusCode::OK, "{login:?}");

    let typed = shown.code(0);
    let request = of.confirms(person.asks(), &of.tester, &first(&shown.id, &typed));
    let answer = of.router.clone().oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.headers()["cache-control"], "no-store");
    assert_eq!(answer.headers()["vary"], "Cookie");
    let cookies: Vec<_> = answer.headers().get_all("set-cookie").iter().collect();
    assert_eq!(cookies.len(), 1);
    let cookie = cookies[0].to_str().unwrap().to_owned();
    let text = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
    let text = String::from_utf8(text.unwrap().to_vec()).unwrap();
    let codes = codes_of(&text);
    let on: Value = serde_json::from_str(&text).unwrap();
    // The login above made one more session.
    assert_eq!(on["sessions_ended"], sessions + 1, "{on}");
    assert_eq!(of.actions()[0], TOTP_ON);
    assert_eq!(of.state.auth.tokens().unwrap().len(), tokens);
    for code in &codes {
        assert!(of.is_good(code), "{code}");
    }

    for old in [&person, &other] {
        let (status, _) = of.read(old.asks(), "/api/session").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (value, rest) = cookie.split_once(';').unwrap();
    let old = person.0["cookie"].to_str().unwrap();
    let id = |cookie: &str| cookie.split_once('.').unwrap().0.to_owned();
    assert_eq!(id(value), id(old));
    assert_ne!(value, old);
    let lasts: i64 = rest.rsplit_once("Max-Age=").unwrap().1.parse().unwrap();
    let ends = before["expires_at"].as_i64().unwrap();
    assert!(
        (ends - now_seconds()..=ends - asked).contains(&lasts),
        "{lasts}"
    );
    let with = |csrf: &str| {
        let mut headers = person.0.clone();
        headers.insert("cookie", value.parse().unwrap());
        headers.insert("x-csrf-token", csrf.parse().unwrap());
        Person(headers)
    };
    let new = with(on["csrf"].as_str().unwrap());
    let (status, session) = of.read(new.asks(), "/api/session").await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["expires_at"], before["expires_at"]);
    assert_eq!(session["csrf"], on["csrf"]);
    assert_eq!(session["recovery_codes_left"], 10);
    let asks = |person: &Person| of.begins(person.asks(), &of.tester, &body(PASSWORD, None));
    let forged = of.ask(asks(&with("the-forgery-token"))).await;
    assert_eq!(forged.0, StatusCode::FORBIDDEN, "{forged:?}");
    let again = of.ask(asks(&new)).await;
    assert!(is(&again, StatusCode::CONFLICT, "factor-on"), "{again:?}");

    let answer = of.ask(Coded::login(PASSWORD, None)).await;
    assert!(is(&answer, NEEDED.0, NEEDED.1), "{answer:?}");
    let answer = of.ask(Coded::login(PASSWORD, Some(&typed))).await;
    assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
    let answer = of.ask(Coded::login(PASSWORD, Some(&codes[3]))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// A second seed takes the place of the first one. The page with the first seed turns nothing on, also with digits
/// that are good for the second one, and no code is judged. A text that is no id gets the same answer. The second
/// seed still works. Break: judge the code with the seed that waits, whatever the caller names.
#[tokio::test]
async fn the_caller_names_the_seed() {
    let mut of = enrolling();
    let (one, two) = (of.person(), of.person());
    let old = of.waits(&one).await;
    let new = of.waits(&two).await;
    assert_ne!((&old.id, &old.base32), (&new.id, &new.base32));
    let before = of.off();
    for id in [
        old.id.as_str(),
        UNKNOWN,
        "",
        &new.id.to_uppercase(),
        &new.id[1..],
    ] {
        let request = of.confirms(one.asks(), &of.tester, &first(id, &new.code(0)));
        let answer = of.ask(request).await;
        assert!(is(&answer, REPLACED.0, REPLACED.1), "{id:?} {answer:?}");
    }
    assert_eq!(of.off(), before);
    assert_eq!((of.charged(), of.failures()), (0, 0));
    let request = of.confirms(one.asks(), &of.tester, &first(&new.id, &new.code(0)));
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// Who gets how far. Another account and an id that is not there get one answer, for an administrator too, and it
/// comes before the password. An API token and a request with no session get nothing.
/// Break: an administrator begins for somebody else.
#[tokio::test]
async fn a_person_turns_on_the_own_factor_alone() {
    let mut of = enrolling();
    let (person, bob) = (of.person(), of.before.bob.clone());
    let shown = of.waits(&person).await;
    let before = of.off();
    let steps = [
        (true, body(PASSWORD, None)),
        (false, first(&shown.id, &shown.code(0))),
    ];
    for (begins, body) in &steps {
        let ask = |builder: Builder, account: &str| match begins {
            true => of.begins(builder, account, body),
            false => of.confirms(builder, account, body),
        };
        let answer = of.ask(ask(Request::builder(), &of.tester)).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{answer:?}");
        let answer = of.ask(ask(signed(), &of.tester)).await;
        let refused = StatusCode::FORBIDDEN;
        assert!(is(&answer, refused, "proof-needed"), "{answer:?}");
        let mut others = Vec::new();
        for account in [bob.as_str(), UNKNOWN] {
            others.push(of.ask(ask(person.asks(), account)).await);
        }
        assert!(is(&others[0], refused, "forbidden"), "{others:?}");
        assert_eq!(others[0], others[1]);
    }
    assert_eq!(of.off(), before);
    assert_eq!((of.charged(), of.failures()), (0, 0));
}

/// A seed that did not get its first code in 10 minutes is gone, and so is one from the time after now.
/// A code for it is not judged, so a wrong one does not count. Break: the first look does not see the age.
#[tokio::test]
async fn a_seed_waits_for_ten_minutes() {
    for (age, is_good) in [(590, true), (610, false), (-60, false)] {
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let mut factor = of.state.auth.second_factor(&of.tester).unwrap().unwrap();
        factor.created_at = UnixSeconds::new(now_seconds() - age);
        state::auth::testing::put_second_factor(&of.state.auth, &of.tester, &factor).unwrap();
        if !is_good {
            let wrong = first(&shown.id, &shown.wrong());
            let answer = of.ask(of.confirms(person.asks(), &of.tester, &wrong)).await;
            assert!(is(&answer, REPLACED.0, REPLACED.1), "{age} {answer:?}");
        }
        let request = of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0)));
        let answer = of.ask(request).await;
        match is_good {
            true => assert_eq!(answer.0, StatusCode::OK, "{age} {answer:?}"),
            false => assert!(is(&answer, REPLACED.0, REPLACED.1), "{age} {answer:?}"),
        }
        assert_eq!(of.charged(), 0, "{age}");
    }
}

/// Ten wrong first codes fill the limit of the account and raise no alarm. After them a right code is not judged, and
/// the words name no recovery code, because there is none. A text that is no code of a phone counts nothing. The login
/// with the password alone goes on.
/// Breaks, each alone: the wrong codes raise the alarm, the words of a login.
#[tokio::test]
async fn wrong_first_codes_fill_the_limit_and_raise_no_alarm() {
    let mut of = enrolling();
    let person = of.person();
    let shown = of.waits(&person).await;
    let ask = |code: &str| of.confirms(person.asks(), &of.tester, &first(&shown.id, code));
    for text in [recovery_text().as_str(), "12345", ""] {
        let answer = of.ask(ask(text)).await;
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        assert!(is(&answer, status, "invalid-code"), "{answer:?}");
        assert!(answer.1.contains(r#""setting":"code""#), "{answer:?}");
    }
    assert_eq!(of.charged(), 0);
    let before = of.off();
    for _ in 0..10 {
        let answer = of.ask(ask(&shown.wrong())).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
        assert!(answer.1.contains(r#""setting":"code""#), "{answer:?}");
    }
    let answer = of.ask(ask(&shown.code(0))).await;
    assert!(is(&answer, FULL.0, FULL.1), "{answer:?}");
    assert!(!answer.1.contains("A recovery code works"), "{answer:?}");
    assert_eq!(of.off(), before);
    assert_eq!(of.wrong_codes(), Vec::<u32>::new());
    assert_eq!(of.guessed().await, Value::Null);
    assert_eq!((of.charged(), of.failures()), (10, 0));
    let answer = of.ask(Coded::login(PASSWORD, None)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// Between the check of the code and the write, the seed is replaced, the session ends, or another tab turns the
/// factor on. The write sees it, turns nothing on, and the right code counts as nothing.
/// Break: the write does not name the seed, or the session.
#[tokio::test]
async fn the_write_of_the_first_code_asks_again() {
    #[derive(Debug, Clone, Copy)]
    enum Now {
        Replaced,
        Ended,
        On,
    }
    for (now, answers) in [
        (Now::Replaced, REPLACED),
        (Now::Ended, (StatusCode::UNAUTHORIZED, "unauthenticated")),
        (Now::On, (StatusCode::CONFLICT, "factor-on")),
    ] {
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let tester = of.tester.clone();
        hooks::after_the_judge(&of.tester, move |store| {
            let mut factor = store.second_factor(&tester).unwrap().unwrap();
            match now {
                Now::Replaced => factor.id = state::FactorId::new([3; 16]),
                Now::On => factor.confirmed_at = Some(UnixSeconds::new(5)),
                Now::Ended => {
                    store.forget_every_session().unwrap();
                    return;
                }
            }
            state::auth::testing::put_second_factor(store, &tester, &factor).unwrap();
        });
        let request = of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0)));
        let answer = of.ask(request).await;
        assert!(is(&answer, answers.0, answers.1), "{now:?} {answer:?}");
        assert!(!of.actions().contains(&TOTP_ON), "{now:?}");
        assert_eq!((of.charged(), of.failures()), (0, 0), "{now:?}");
        let factor = of.state.auth.factor_on(&of.tester).unwrap();
        assert_eq!(factor.is_some(), matches!(now, Now::On), "{now:?}");
        assert_eq!(factor.map_or(0, |factor| factor.recovery_codes_left), 0);
        let (status, _) = of.read(person.asks(), "/api/session").await;
        let ended = matches!(now, Now::Ended);
        assert_eq!(status == StatusCode::UNAUTHORIZED, ended, "{now:?}");
    }
}

/// A write that fails at its last step answers 500. The old cookie works, no factor is on, and the same code turns it
/// on once the store works again. Break: a write for each step.
#[tokio::test]
async fn a_confirmation_that_fails_in_the_middle_changes_nothing() {
    let mut of = enrolling();
    let person = of.person();
    let shown = of.waits(&person).await;
    let before = of.state.auth.second_factor(&of.tester).unwrap();
    let mark = of.mark();
    let root = of._dir.path().join("state");
    state::auth::testing::break_table(&root, "account_changes").unwrap();
    let typed = first(&shown.id, &shown.code(0));
    let request = of.confirms(person.asks(), &of.tester, &typed);
    let answer = of.ask(request).await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    assert!(is(&answer, status, "storage"), "{answer:?}");
    assert_eq!(of.state.auth.second_factor(&of.tester).unwrap(), before);
    assert_eq!(of.state.auth.factor_on(&of.tester).unwrap(), None);
    assert!(of.mark() == mark);
    assert_eq!((of.charged(), of.failures()), (0, 0));
    for session in [person.asks(), of.sessions.pop().unwrap()] {
        let (status, _) = of.read(session, "/api/session").await;
        assert_eq!(status, StatusCode::OK, "a session ended");
    }
    state::auth::testing::mend_table(&root, "account_changes").unwrap();
    let request = of.confirms(person.asks(), &of.tester, &typed);
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let left = of.state.auth.factor_on(&of.tester).unwrap().unwrap();
    assert_eq!(left.recovery_codes_left, 10);
}

/// A server with no key, or whose secret task refuses, keeps no seed. The answer has no reason, because the log has
/// it. A seed that waited before stays. Break: an answer with the words of the refusal.
#[tokio::test]
async fn no_key_leaves_no_seed() {
    for refusal in [
        None,
        Some(NoSealingKey::Refused),
        Some(NoSealingKey::Stopping),
    ] {
        let mut of = enrolling();
        let person = of.person();
        of.waits(&person).await;
        keys(&mut of, refusal);
        if refusal.is_none() {
            of.state.node_secrets = None;
            of.reads_on_threads(Duration::from_secs(60));
        }
        let before = of.off();
        let request = of.begins(person.asks(), &of.tester, &body(PASSWORD, None));
        let answer = of.ask(request).await;
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, status, "no-seal-key"), "{answer:?}");
        assert!(!answer.1.contains("stops"), "{answer:?}");
        assert_eq!(of.off(), before, "{refusal:?}");
        assert_eq!(of.failures(), 0, "{refusal:?}");
    }
}

/// The file of the key goes after the first step. The memory still has the key, so the server can judge the code, but
/// after a restart no code would be right. So a right code turns nothing on and counts as nothing. A wrong code is a
/// wrong code, and the secret task gets no ask for it. With the file back, the same code turns the factor on.
/// Breaks, each alone: no ask at the second step, the ask comes before the verdict.
#[tokio::test]
async fn a_key_that_goes_after_the_seed_turns_nothing_on() {
    for refusal in [
        None,
        Some(NoSealingKey::Refused),
        Some(NoSealingKey::Stopping),
        Some(NoSealingKey::NoAnswer),
    ] {
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let asked = keys(&mut of, refusal);
        if refusal.is_none() {
            of.state.node_secrets = None;
            of.reads_on_threads(Duration::from_secs(60));
        }
        let before = of.off();
        let confirms = |of: &Coded, code: &str| {
            of.confirms(person.asks(), &of.tester, &first(&shown.id, code))
        };
        let answer = of.ask(confirms(&of, &shown.wrong())).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{refusal:?}");
        assert_eq!(of.charged(), 1, "{refusal:?}");

        let typed = shown.code(0);
        let answer = of.ask(confirms(&of, &typed)).await;
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, status, "no-seal-key"), "{answer:?}");
        let asks = usize::from(refusal.is_some());
        assert_eq!(asked.load(Ordering::SeqCst), asks, "{refusal:?}");
        assert_eq!((of.charged(), of.failures()), (1, 0), "{refusal:?}");
        assert_eq!(of.off(), before, "{refusal:?}");
        assert_eq!(of.state.auth.factor_on(&of.tester).unwrap(), None);
        let (status, _) = of.read(person.asks(), "/api/session").await;
        assert_eq!(status, StatusCode::OK, "{refusal:?}");

        keys(&mut of, None);
        let answer = of.ask(confirms(&of, &typed)).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
}

/// The ask of the second step has the end of the request too. A key that comes in time leaves the write its part, and
/// the factor is on. A key that does not come in time turns nothing on, and the code does not count.
/// Break: the ask has its whole wait.
#[tokio::test]
async fn a_slow_key_leaves_the_write_its_time() {
    for in_time in [true, false] {
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let (control, mut asks) = SecretControl::channel();
        of.state.node_secrets = Some(control);
        of.reads_on_threads(Duration::from_secs(60));
        let before = of.off();
        let (judging, judged) = mpsc::channel();
        let (go_on, goes_on) = mpsc::channel();
        hooks::after_the_judge(&of.tester, move |_| {
            judging.send(()).unwrap();
            goes_on.recv().unwrap();
        });
        let asked =
            of.send(of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0))));
        let long = Duration::from_secs(20);
        let is_there = crate::testing::within(long, || judged.try_recv().is_ok());
        assert!(is_there.await, "the code was not judged");
        let passes = async |seconds| {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
        };
        passes(18).await;
        go_on.send(()).unwrap();
        let Some(SecretAsk::Sealing(SealingAsk { reply, permit })) = asks.recv().await else {
            panic!("no ask");
        };
        let key = state::SealingKey::of_durable(of.seal_key());
        if in_time {
            // 28 seconds of the 35 of the request. The ask has 30.
            passes(10).await;
            drop(permit);
            reply.send(Ok(key)).unwrap();
            let answer = asked.await.unwrap();
            assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
            assert_eq!(of.charged(), 0);
            continue;
        }
        // 31 seconds of the request, and 13 of the 20 of the control.
        passes(13).await;
        let answer = asked.await.unwrap();
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, status, "no-seal-key"), "{answer:?}");
        drop(permit);
        assert!(reply.send(Ok(key)).is_err(), "somebody took the late key");
        assert_eq!(of.off(), before);
        assert_eq!((of.charged(), of.failures()), (0, 0));
    }
}

/// The ask for the key and the write have one end, the one of the request. The password took a part of the time, so
/// the ask ends sooner than its own wait. The person gets an answer of the route, and a key that comes later makes no
/// seed. Break: the ask has its whole wait.
#[tokio::test]
async fn a_key_that_comes_too_late_makes_no_seed() {
    let (mut of, mut asks) = asking();
    let person = of.person();
    let before = of.off();
    let idle = Arc::strong_count(&of.state.auth);
    let long = Duration::from_secs(20);
    let (started, reached) = mpsc::channel();
    let (release, released) = mpsc::channel();
    crate::routes::HELD_STALL.with(|cell| {
        cell.set(Some(crate::zone_records::Stall {
            started,
            release: released,
        }));
    });
    let asked = of.send(of.begins(person.asks(), &of.tester, &body(PASSWORD, None)));
    let is_there = crate::testing::within(long, || reached.try_recv().is_ok());
    assert!(is_there.await, "the hash was not reached");
    let passes = async |seconds| {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    };
    passes(18).await;
    release.send(()).unwrap();
    let Some(SecretAsk::Sealing(SealingAsk { reply, permit })) = asks.recv().await else {
        panic!("no ask");
    };
    // 31 seconds of the 35 of the request, and 13 of the 20 of the control.
    passes(13).await;
    let answer = asked.await.unwrap();
    let status = StatusCode::SERVICE_UNAVAILABLE;
    assert!(is(&answer, status, "no-seal-key"), "{answer:?}");
    drop(permit);
    let late = reply.send(Ok(state::SealingKey::of_durable(of.seal_key())));
    assert!(late.is_err(), "somebody took the late key");
    let ended = crate::testing::within(long, || Arc::strong_count(&of.state.auth) == idle);
    assert!(ended.await);
    assert_eq!(of.off(), before);
}

/// The time of the request ends where the task of the write waits for its thread. The answer says that the outcome is
/// not known, and the write does nothing, in both steps. Break: the task of the write does not look at the bound.
#[tokio::test]
async fn a_step_whose_time_is_over_writes_nothing() {
    for begins in [true, false] {
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let before = of.off();
        let idle = Arc::strong_count(&of.state.auth);
        let long = Duration::from_secs(20);
        let stall = || {
            let (started, reached) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let stall = crate::zone_records::Stall {
                started,
                release: released,
            };
            crate::routes::HELD_STALL.with(|cell| cell.set(Some(stall)));
            (reached, release)
        };
        let (mut reached, mut release) = stall();
        let asked = of.send(match begins {
            true => of.begins(person.asks(), &of.tester, &body(PASSWORD, None)),
            false => of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0))),
        });
        // The hash of the password is the first of these tasks at a new seed.
        for more in (0..=usize::from(begins)).rev() {
            let is_there = crate::testing::within(long, || reached.try_recv().is_ok());
            assert!(is_there.await, "a task was not reached");
            if more > 0 {
                let next = stall();
                release.send(()).unwrap();
                (reached, release) = next;
            }
        }
        tokio::time::pause();
        tokio::time::advance(crate::REQUEST_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        let answer = asked.await.unwrap();
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, status, "still-writing"), "{answer:?}");
        release.send(()).unwrap();
        let ended = crate::testing::within(long, || Arc::strong_count(&of.state.auth) == idle);
        assert!(ended.await, "{begins}");
        assert_eq!(of.off(), before, "{begins}");
        assert_eq!((of.charged(), of.failures()), (0, 0), "{begins}");
    }
}

/// A client that goes away between the check of its code and the write leaves a whole change: the factor is on with
/// ten codes. The person comes back with the password and the next code of the phone, and makes new codes.
/// Break: the request alone runs the write.
#[tokio::test]
async fn a_lost_answer_leaves_a_way_in() {
    let mut of = enrolling();
    let person = of.person();
    let shown = of.waits(&person).await;
    let (judging, judged) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel();
    hooks::after_the_judge(&of.tester, move |_| {
        judging.send(()).unwrap();
        goes_on.recv().unwrap();
    });
    let asked = of.send(of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0))));
    let long = Duration::from_secs(10);
    let is_there = crate::testing::within(long, || judged.try_recv().is_ok());
    assert!(is_there.await, "the code was not judged");
    asked.abort();
    assert!(asked.await.unwrap_err().is_cancelled());
    go_on.send(()).unwrap();
    let on = crate::testing::within(long, || {
        of.state.auth.factor_on(&of.tester).unwrap().is_some()
    });
    assert!(on.await);
    let left = of.state.auth.factor_on(&of.tester).unwrap().unwrap();
    assert_eq!(left.recovery_codes_left, 10);
    let (status, _) = of.read(person.asks(), "/api/session").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let answer = of.ask(Coded::login(PASSWORD, Some(&shown.code(1)))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// Both steps with a wrong code between them, then a login with no code and one with a code: the answers, the cookies,
/// the `Debug` text of the headers and the seed.
async fn both_steps() -> (Coded, Vec<String>, Vec<String>, String, Shown) {
    let mut of = enrolling();
    let person = of.person();
    let mut answers = Vec::new();
    let mut cookies = Vec::new();
    let mut printed = String::new();
    let mut shown: Option<Shown> = None;
    for step in 0..5 {
        let request = match (step, &shown) {
            (0, _) | (_, None) => of.begins(person.asks(), &of.tester, &body(PASSWORD, None)),
            (1, Some(shown)) => {
                let wrong = first(&shown.id, &shown.wrong());
                of.confirms(person.asks(), &of.tester, &wrong)
            }
            (2, Some(shown)) => {
                let right = first(&shown.id, &shown.code(0));
                of.confirms(person.asks(), &of.tester, &right)
            }
            (_, Some(shown)) => {
                Coded::login(PASSWORD, (step == 4).then(|| shown.code(1)).as_deref())
            }
        };
        let answer = of.router.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.headers()["cache-control"], "no-store", "{step}");
        writeln!(printed, "{:?}", answer.headers()).unwrap();
        for cookie in answer.headers().get_all("set-cookie") {
            cookies.push(cookie.to_str().unwrap().to_owned());
        }
        let whole = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
        answers.push(String::from_utf8(whole.unwrap().to_vec()).unwrap());
        shown = shown.or_else(|| Some(Shown::of(&answers[0])));
    }
    (of, answers, cookies, printed, shown.unwrap())
}

/// The seed, its link, the codes and the new secret of the session are in no line of the log at the finest level, in
/// no row, in no other answer and in no file of the state, and no `Debug` form shows them. The headers of each answer
/// and of a login are there too. Each answer says `no-store`.
/// Break: one line with the seed, from the thread of the write.
#[test]
fn no_seed_leaves_but_in_its_answer() {
    let mut done = None;
    let log = crate::node_secrets::tests::traced(false, || async {
        done = Some(both_steps().await);
    });
    let (of, answers, cookies, printed, shown) = done.unwrap();
    let codes = codes_of(&answers[2]);
    let new_cookie = cookies[0].split_once(';').unwrap().0;
    let secret = |cookie: &str| cookie.split_once('.').unwrap().1.to_owned();
    let login = secret(cookies[1].split_once(';').unwrap().0);
    let secret = secret(new_cookie);

    let mut seen = log;
    assert!(seen.contains("a second factor was turned on"), "{seen}");
    for at in [1, 3, 4] {
        seen.push_str(&answers[at]);
    }
    assert!(printed.contains("set-cookie"), "{printed}");
    seen.push_str(&printed);
    seen.push_str(&of.kept());
    let asked: FirstCode = serde_json::from_str(&first(&shown.id, &shown.code(0))).unwrap();
    assert_eq!(format!("{asked:?}"), "FirstCode(..)");
    let mut folders = vec![of._dir.path().to_path_buf()];
    let mut octets_of_files = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if let Ok(octets) = std::fs::read(&path) {
                seen.push_str(&String::from_utf8_lossy(&octets));
                octets_of_files.push(octets);
            }
        }
    }
    assert!(octets_of_files.len() > 1, "the state file and its log");
    let seed = shown.seed.expose();
    for octets in &octets_of_files {
        assert!(!octets.windows(seed.len()).any(|part| part == seed));
    }
    let secrets = codes.iter().map(String::as_str);
    for secret in secrets.chain([
        shown.base32.as_str(),
        &shown.link,
        &secret,
        &login,
        PASSWORD,
    ]) {
        assert!(!seen.contains(secret), "{secret} is there");
        let bare = secret.replace('-', "");
        assert!(!seen.contains(&bare), "{secret} is there with no sign");
    }
}

/// Both answers have the room that they need, so no buffer grows and no copy stays. The longest name has a sign that
/// the link escapes in each octet, and the link in the answer is the whole one. Break: a smaller room.
#[test]
fn the_answers_of_both_steps_fit_their_rooms() {
    let seed = TotpSeed::new([0xa5; TotpSeed::LEN]);
    for name in [
        "\u{e9}".repeat(64),
        "?&=#%/:@ \"\\+<>'".repeat(4),
        String::from("a"),
    ] {
        let link = seed.link(&name).expose().to_owned();
        let shown = Enrollment {
            enrollment: "f".repeat(32),
            secret: seed.base32(),
            link: seed.link(&name),
            expires_at: UnixSeconds::new(i64::MIN),
        };
        let text = rendered(&shown, SEED_ROOM + link.len()).unwrap();
        let shown = Shown::of(std::str::from_utf8(&text).unwrap());
        assert_eq!(shown.link, link);
        let escaped = link.strip_prefix("otpauth://totp/Tadoru:").unwrap();
        let (escaped, rest) = escaped.split_once('?').unwrap();
        let mut octets = Vec::new();
        let mut signs = escaped.bytes();
        while let Some(sign) = signs.next() {
            if sign != b'%' {
                octets.push(sign);
                continue;
            }
            let pair = [signs.next().unwrap(), signs.next().unwrap()];
            let pair = std::str::from_utf8(&pair).unwrap();
            octets.push(u8::from_str_radix(pair, 16).unwrap());
        }
        assert_eq!(octets, name.as_bytes());
        assert_eq!(rest, format!("secret={}&issuer=Tadoru", shown.base32));
    }
    let on = FactorTurnedOn {
        recovery_codes: state::RecoveryCodes::generate().unwrap().texts().collect(),
        sessions_ended: usize::MAX,
        csrf: tadoru_core::Secret::generate(32),
    };
    let text = rendered(&on, TURNED_ON_ROOM).unwrap();
    assert_eq!(codes_of(std::str::from_utf8(&text).unwrap()).len(), 10);
}

/// The enrollment commits while a request with the old cookie waits between the read of its session and the read of
/// its rights: in the guard, which reads first, in the handler, and in the health of a TCP door, which has no guard. The
/// request is 401, and it is no failed try, because its cookie was right. An API token passes the same stop.
/// Break: the second read compares the id of the session alone.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_cookie_does_not_pass_beside_the_enrollment() {
    use crate::Door::{Api, Socket};
    use std::sync::atomic::Ordering::SeqCst;
    for (door, path, read, token) in [
        (Socket, "/api/session", 2, false),
        (Socket, "/api/session", 4, false),
        (Socket, "/api/tokens", 2, false),
        (Socket, "/api/tokens", 4, false),
        (Api, "/api/health", 2, false),
        (Socket, "/api/tokens", 2, true),
        (Socket, "/api/tokens", 4, true),
        (Api, "/api/health", 2, true),
    ] {
        let case = format!("{door:?} {path} {read} {token}");
        let mut of = enrolling();
        let person = of.person();
        let shown = of.waits(&person).await;
        let asks = if token {
            signed()
        } else {
            let mut asks = person.asks();
            let cookie = person.0["cookie"].to_str().unwrap();
            if door == Api {
                let cookie = format!("__Host-{cookie}").parse().unwrap();
                asks.headers_mut().unwrap().insert("cookie", cookie);
            }
            asks
        };
        let failed = || -> u32 {
            let tries = of.state.attempts.count_all();
            tries.values().map(|(failures, _)| failures).sum()
        };
        assert_eq!(failed(), 0, "{case}");

        let reads = &of.state.auth_reads;
        let (arrived, go) = reads.stop_at(reads.started.load(SeqCst) + read);
        let router = crate::testing::router(of.state.clone(), door);
        let request = asks.uri(path).body(Body::empty()).unwrap();
        let asked = tokio::spawn(async move { call(&router, request).await });
        tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(20)))
            .await
            .unwrap()
            .expect("the read of the rights reached its gate");
        let confirms = of.confirms(person.asks(), &of.tester, &first(&shown.id, &shown.code(0)));
        let on = of.ask(confirms).await;
        assert_eq!(on.0, StatusCode::OK, "{case}: {on:?}");
        go.send(()).unwrap();

        let answer = asked.await.unwrap();
        if token {
            assert_eq!(answer.0, StatusCode::OK, "{case}: {answer:?}");
        } else {
            let refused = is(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
            assert!(refused, "{case}: {answer:?}");
        }
        assert_eq!(failed(), 0, "{case}");
    }
}

#[path = "factor_rule_tests.rs"]
mod rule;
