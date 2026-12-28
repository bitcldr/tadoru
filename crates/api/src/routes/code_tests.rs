//! The code of the second factor through each route that takes a password: what a right one opens, what each other
//! answer says and counts, and that no answer to a wrong password tells of a factor.

use std::time::{Duration, Instant, SystemTime};

use axum::http::header::RETRY_AFTER;
use serde_json::{Value, json};
use tadoru_core::totp::{RecoveryCode, TotpSeed, TotpStep};
use tower::ServiceExt as _;

use super::ways::{image, setting, town, ways};
use super::*;
use crate::auth::codes::Place;
use crate::routes::login::hooks;

const WRONG: &str = "not the passphrase";

/// A served socket door whose tester has a second factor that is on, with one recovery code.
struct Coded {
    _dir: tempfile::TempDir,
    state: crate::ApiState,
    router: axum::Router,
    /// Sessions of the tester of before the factor, because a session needs a code now.
    sessions: Vec<axum::http::request::Builder>,
    tester: String,
    before: super::ways::Town,
}

fn seed() -> TotpSeed {
    TotpSeed::new([9; TotpSeed::LEN])
}

fn recovery() -> RecoveryCode {
    RecoveryCode::new([5; RecoveryCode::LEN])
}

fn recovery_text() -> String {
    recovery().text().expose().to_string()
}

/// The code of the phone `ahead` steps from now. The server takes 0 and 1.
fn code(ahead: u64) -> String {
    let now = TotpStep::at(UnixSeconds::new(now_seconds())).unwrap();
    let step = TotpStep::new(now.value() + ahead);
    seed().code_at(step).text().expose().to_string()
}

/// Six digits that are the code of no step near now.
fn wrong_code() -> String {
    let near: Vec<_> = (0..3)
        .map(code)
        .chain([seed()
            .code_at(TotpStep::new(
                TotpStep::at(UnixSeconds::new(now_seconds()))
                    .unwrap()
                    .value()
                    - 1,
            ))
            .text()
            .expose()
            .to_string()])
        .collect();
    (0..5)
        .map(|n| format!("{n:06}"))
        .find(|code| !near.contains(code))
        .unwrap()
}

impl Coded {
    fn new() -> Self {
        Self::with_key(true)
    }

    /// `opens` says whether the server holds the key that seals the seed.
    fn with_key(opens: bool) -> Self {
        let (dir, mut state, _) = door();
        let key = Arc::new(state::SealKey::generate().unwrap());
        if opens {
            let key = Arc::clone(&key);
            state.seal_key = Some(crate::SealKeyNow::new(move || Some(Arc::clone(&key))));
        }
        let before = town(&state);
        let sessions = (0..20).map(|_| person(&state.auth)).collect();
        let tester = state.auth.account_named("tester").unwrap().unwrap().id;
        super::second_factor::factor_under(&state.auth, key, true);
        state::auth::testing::put_recovery_code(&state.auth, &tester, &recovery()).unwrap();
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        Self {
            _dir: dir,
            state,
            router,
            sessions,
            tester,
            before,
        }
    }

    fn login(password: &str, code: Option<&str>) -> Request<Body> {
        let mut body = json!({"user": "tester", "password": password});
        if let Some(code) = code {
            body["code"] = json!(code);
        }
        with_body(
            Request::builder(),
            "POST",
            "/api/session",
            &body.to_string(),
        )
    }

    /// A new token with the proof of this password and code.
    fn token(&mut self, password: &str, code: Option<&str>) -> Request<Body> {
        let body = json!({"proof": proof(password, code)}).to_string();
        with_body(self.sessions.pop().unwrap(), "POST", "/api/tokens", &body)
    }

    /// A new own password.
    fn own(&mut self, password: &str, code: Option<&str>) -> Request<Body> {
        let mut body = proof(password, code);
        body["current"] = body["password"].take();
        body["password"] = json!("a new long passphrase");
        let path = format!("/api/accounts/{}/password", self.tester);
        with_body(
            self.sessions.pop().unwrap(),
            "PUT",
            &path,
            &body.to_string(),
        )
    }

    /// The three kinds of a use of the password, with the field that a refusal of the code names.
    fn uses(
        &mut self,
        password: &str,
        code: Option<&str>,
    ) -> [(&'static str, Option<&'static str>, Request<Body>); 3] {
        [
            ("login", None, Self::login(password, code)),
            ("token", Some("proof"), self.token(password, code)),
            ("own", Some("code"), self.own(password, code)),
        ]
    }

    async fn ask(&self, request: Request<Body>) -> (StatusCode, String) {
        call(&self.router, request).await
    }

    fn mark(&self) -> state::AccountMark {
        self.state.auth.account(&self.tester).unwrap().unwrap().mark
    }

    /// The accounts, the groups and the histories, with the tokens and the acts of the sessions.
    fn all(&self) -> String {
        format!(
            "{} {:?} {:?}",
            image(&self.state),
            self.state.auth.tokens().unwrap().len(),
            self.state.auth.session_acts(1000).unwrap().len()
        )
    }

    /// `guessed_codes` of the health, for an admin with a token. A caller with no credential never gets them.
    async fn guessed(&self) -> Value {
        let mut seen = Vec::new();
        for caller in [Request::builder(), signed()] {
            let health = caller.uri("/api/health").body(Body::empty()).unwrap();
            let (status, health) = self.ask(health).await;
            assert_eq!(status, StatusCode::OK, "{health}");
            let mut health: Value = serde_json::from_str(&health).unwrap();
            seen.push(health["guessed_codes"].take());
        }
        assert_eq!(seen[0], Value::Null);
        seen.remove(1)
    }

    /// No wrong code of the tester counts: there is room for all of a day.
    fn all_places_are_free(&self) {
        let mark = self.mark();
        let codes = &self.state.attempts.codes;
        let places: Vec<_> = (0..crate::auth::codes::WRONG_CODES)
            .map(|_| codes.begin(&self.tester, &mark, Instant::now()).unwrap())
            .collect();
        places.into_iter().for_each(Place::given_back);
    }

    /// The failed logins that the count of the account has.
    fn failures(&self) -> usize {
        self.state.attempts.accounts_counted().0
    }
}

fn proof(password: &str, code: Option<&str>) -> Value {
    let mut proof = json!({"password": password});
    if let Some(code) = code {
        proof["code"] = json!(code);
    }
    proof
}

fn is(answer: &(StatusCode, String), status: StatusCode, name: &str) -> bool {
    answer.0 == status && kind(&answer.1) == format!("/problems/{name}")
}

const NEEDED: (StatusCode, &str) = (StatusCode::UNAUTHORIZED, "code-needed");
const NOT_RIGHT: (StatusCode, &str) = (StatusCode::UNAUTHORIZED, "code-wrong");
const FULL: (StatusCode, &str) = (StatusCode::TOO_MANY_REQUESTS, "too-many-codes");

/// The right password with no code gets `code-needed` on each route. It writes nothing, counts no failure and clears
/// none, and makes no address known. With the code each works, and a code works once.
/// Breaks, each alone: the answer settles the try as a success. The write takes no code.
#[tokio::test]
async fn each_use_of_a_password_needs_the_code() {
    for turn in 0..3 {
        let mut of = Coded::new();
        let before = of.all();
        for _ in 0..3 {
            let (name, _, wrong) = of.uses(WRONG, None).into_iter().nth(turn).unwrap();
            let status = of.ask(wrong).await.0;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        }
        let keys = of.state.attempts.count_all();
        let failures = of.failures();
        let (name, field, request) = of.uses(PASSWORD, None).into_iter().nth(turn).unwrap();
        let answer = of.ask(request).await;
        assert!(is(&answer, NEEDED.0, NEEDED.1), "{name}: {answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), field, "{name}");
        assert_eq!(of.all(), before, "{name}: something was written");
        assert_eq!(of.state.attempts.count_all(), keys, "{name}");
        assert_eq!(of.failures(), failures, "{name}");
        assert_eq!(of.state.attempts.accounts_kept(&of.tester), 0, "{name}");

        let now = code(0);
        let [again, right] = [(); 2].map(|()| {
            let (_, _, request) = of.uses(PASSWORD, Some(&now)).into_iter().nth(turn).unwrap();
            request
        });
        let answer = of.ask(right).await;
        assert_eq!(answer.0, StatusCode::OK, "{name}: {answer:?}");
        // The new own password ended the session of the other request.
        if turn != 2 {
            let answer = of.ask(again).await;
            assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{name}: {answer:?}");
            assert_eq!(setting(&answer.1).as_deref(), field, "{name}");
        }
    }
}

/// Two requests with one code at once, both after their judge and before their write: one wins, and the other gets
/// `code-wrong` and counts as a wrong code. For two logins, two proofs, and a login with a proof.
/// Break: the write does not ask whether the code was used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_code_is_good_for_one_of_two_requests() {
    for logins in 0..3 {
        let mut of = Coded::new();
        let text = code(0);
        let requests: Vec<_> = (0..2)
            .map(|n| match n < logins {
                true => Coded::login(PASSWORD, Some(&text)),
                false => of.token(PASSWORD, Some(&text)),
            })
            .collect();
        let both = Arc::new(std::sync::Barrier::new(2));
        for _ in 0..2 {
            let both = Arc::clone(&both);
            hooks::after_the_judge(&of.tester, move |_| {
                both.wait();
            });
        }
        let mut asked = tokio::task::JoinSet::new();
        for request in requests {
            let router = of.router.clone();
            asked.spawn(async move { call(&router, request).await });
        }
        let answers = asked.join_all().await;
        let good = answers
            .iter()
            .filter(|(status, _)| *status == StatusCode::OK);
        assert_eq!(good.count(), 1, "{logins}: {answers:?}");
        let used = answers
            .iter()
            .filter(|answer| is(answer, NOT_RIGHT.0, NOT_RIGHT.1));
        assert_eq!(used.count(), 1, "{logins}: {answers:?}");
    }
}

/// Ten wrong codes of the phone, in a login, a proof and a new own password together, and then none is judged: a
/// right one gets 429 with the wait, through the other door too, and after a good login with the recovery code. The
/// wrong ones count at no key of the password. The good login says how many came before it.
/// Breaks, each alone: a wrong code of the phone counts as a failed login. A good login clears the codes of the day.
/// One of the routes takes no place.
#[tokio::test]
async fn ten_wrong_codes_close_the_codes_and_not_the_recovery_code() {
    let mut of = Coded::new();
    let (kept, _logging) = crate::testing::capture();
    let wrong = wrong_code();
    let mut requests: Vec<_> = (0..3)
        .flat_map(|_| of.uses(PASSWORD, Some(&wrong)))
        .collect();
    requests.push(("login", None, Coded::login(PASSWORD, Some(&wrong))));
    for (name, field, request) in requests {
        let answer = of.ask(request).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{name}: {answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), field, "{name}");
    }
    assert_eq!(of.failures(), 0);
    assert_eq!(
        of.guessed().await,
        json!([{"account": "tester", "wrong_codes": 10}])
    );
    let past = crate::testing::within(Duration::from_secs(5), || {
        let acts = of.state.auth.session_acts(100).unwrap();
        acts.iter()
            .filter(|act| act.action == "codes-guessed")
            .count()
            == 1
    });
    assert!(past.await, "the audit has no row");

    let full = || Coded::login(PASSWORD, Some(&code(0)));
    for (name, _, request) in of.uses(PASSWORD, Some(&code(0))) {
        let answer = of.ask(request).await;
        assert!(is(&answer, FULL.0, FULL.1), "{name}: {answer:?}");
    }
    let network = crate::testing::router(of.state.clone(), crate::Door::Api);
    for router in [&of.router, &network] {
        let answer = router.clone().oneshot(full()).await.unwrap();
        assert_eq!(answer.status(), FULL.0);
        let wait: u32 = answer.headers()[RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((86_000..=86_401).contains(&wait), "{wait}");
    }

    let answer = of.ask(Coded::login(PASSWORD, Some(&recovery_text()))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let said: Value = serde_json::from_str(&answer.1).unwrap();
    assert_eq!(said["wrong_codes_before"], 10);
    assert_eq!(said["recovery_codes_left"], 0);
    let answer = of.ask(full()).await;
    assert!(is(&answer, FULL.0, FULL.1), "{answer:?}");
    assert!(of.state.attempts.codes.guessed().is_empty());

    let log = kept.text();
    assert_eq!(
        log.matches("came with the right password").count(),
        10,
        "{log}"
    );
    for secret in [wrong.as_str(), &recovery_text(), PASSWORD] {
        assert!(!log.contains(secret), "{log}");
    }
}

/// The health names the accounts of now: one with ten wrong codes goes from it with a new password, and one that is
/// removed goes too, with no code after either. Break: list what the count holds.
#[tokio::test]
async fn the_health_forgets_an_account_that_changed() {
    let of = Coded::new();
    let auth = &of.state.auth;
    let ten = |id: &str| {
        let mark = auth.account(id).unwrap().unwrap().mark;
        for _ in 0..10 {
            let codes = &of.state.attempts.codes;
            codes.begin(id, &mark, Instant::now()).unwrap().wrong();
        }
    };
    ten(&of.tester);
    ten(&of.before.bob);
    let (by, now) = (Acting::cli("test", "test"), UnixSeconds::new(300));
    let count = |name: &str| json!({"account": name, "wrong_codes": 10});
    assert_eq!(of.guessed().await, json!([count("bob"), count("tester")]));
    let host = state::Vouch::Host;
    let set = auth.set_password(&of.before.bob, "another", None, host, &by, now);
    assert!(matches!(set.unwrap(), state::Replaced::Applied { .. }));
    assert_eq!(of.guessed().await, json!([count("tester")]));
    ten(&of.before.bob);
    assert_eq!(of.guessed().await, json!([count("bob"), count("tester")]));
    auth.remove_account(&of.before.bob, &by, now).unwrap();
    assert_eq!(of.guessed().await, json!([count("tester")]));
}

/// A wrong or a used recovery code counts as a failed login and takes no place among the codes of the phone.
/// Break: it takes a place, or it counts nowhere.
#[tokio::test]
async fn a_wrong_recovery_code_is_a_failed_login() {
    let mut of = Coded::new();
    let wrong = RecoveryCode::new([6; RecoveryCode::LEN]).text();
    for (name, _, request) in of.uses(PASSWORD, Some(wrong.expose())) {
        let answer = of.ask(request).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{name}: {answer:?}");
    }
    for _ in 0..97 {
        of.state
            .attempts
            .account_failed(Some((&of.tester, "tester")));
    }
    let past = of.state.attempts.accounts_past();
    assert_eq!(past, [("tester".to_owned(), 100)]);
    let answer = of.ask(Coded::login(PASSWORD, Some(&code(0)))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// A wrong password gets one answer: with a code or with none, for an account with a factor, for one with none and for
/// a name with no account. No code is judged and no seed opens. Break: the code is judged first.
#[tokio::test]
async fn a_wrong_password_tells_nothing_of_a_factor() {
    // The seed does not open here, and a judge says so in the log.
    let of = Coded::with_key(false);
    let (kept, _logging) = crate::testing::capture();
    let mut answers = Vec::new();
    let mut reads = Vec::new();
    for user in ["tester", "bob", "nobody"] {
        for code in [None, Some(code(0)), Some(recovery_text())] {
            let mut body = json!({"user": user, "password": WRONG});
            if let Some(code) = code {
                body["code"] = json!(code);
            }
            let before = of.state.auth_reads.started.load(Ordering::SeqCst);
            let request = with_body(
                Request::builder(),
                "POST",
                "/api/session",
                &body.to_string(),
            );
            answers.push(of.ask(request).await);
            reads.push(of.state.auth_reads.started.load(Ordering::SeqCst) - before);
        }
    }
    assert_eq!(answers[0].0, StatusCode::UNAUTHORIZED);
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    assert!(reads.iter().all(|count| *count == reads[0]), "{reads:?}");
    let log = kept.text();
    assert!(!log.contains("second factor"), "{log}");
    of.all_places_are_free();
}

/// A wrong `current` gets one answer, whatever code comes beside it, and no code is judged. Break: judge the code
/// before the current password.
#[tokio::test]
async fn a_wrong_current_password_tells_nothing_of_a_code() {
    let mut of = Coded::new();
    let before = of.all();
    let codes = [
        None,
        Some(code(0)),
        Some(wrong_code()),
        Some(recovery_text()),
    ];
    let mut answers = Vec::new();
    for code in codes {
        let request = of.own(WRONG, code.as_deref());
        answers.push(of.ask(request).await);
    }
    assert_ne!(answers[0].0, StatusCode::OK);
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    assert_eq!(of.all(), before);
    of.all_places_are_free();
}

/// An account with no second factor that sends a code gets the answer of one with no code: the code is ignored.
/// Break: a code for an account with no factor is refused.
#[tokio::test]
async fn an_account_with_no_factor_ignores_a_code() {
    let (_dir, state, _) = door();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    let path = format!("/api/accounts/{tester}/password");
    for text in ["000000", &recovery_text()] {
        let token = json!({"proof": proof(PASSWORD, Some(text))}).to_string();
        let own = json!({"current": PASSWORD, "password": PASSWORD, "code": text}).to_string();
        for request in [
            Coded::login(PASSWORD, Some(text)),
            with_body(person(&state.auth), "POST", "/api/tokens", &token),
            with_body(person(&state.auth), "PUT", &path, &own),
        ] {
            let uri = request.uri().clone();
            let answer = call(&router, request).await;
            assert_eq!(answer.0, StatusCode::OK, "{uri}: {answer:?}");
            assert!(!answer.1.contains("wrong_codes_before"), "{answer:?}");
            assert!(!answer.1.contains("recovery_codes_left"), "{answer:?}");
        }
    }
}

/// A text that is no code is refused before anything is read, with one answer for each name, and it counts nowhere.
/// Break: read the code after the account.
#[tokio::test]
async fn a_text_that_is_no_code_says_nothing_of_the_account() {
    let of = Coded::new();
    let mut answers = Vec::new();
    let before = of.state.auth_reads.started.load(Ordering::SeqCst);
    for (user, password) in [("tester", PASSWORD), ("tester", WRONG), ("nobody", WRONG)] {
        for text in ["", "12345", "0123456789abcdef"] {
            let body = json!({"user": user, "password": password, "code": text}).to_string();
            let request = with_body(Request::builder(), "POST", "/api/session", &body);
            answers.push(of.ask(request).await);
        }
    }
    let first = &answers[0];
    assert!(is(first, StatusCode::UNPROCESSABLE_ENTITY, "invalid-code"));
    assert_eq!(setting(&first.1).as_deref(), Some("code"));
    assert!(answers.iter().all(|answer| answer == first), "{answers:?}");
    assert_eq!(of.state.auth_reads.started.load(Ordering::SeqCst), before);
    assert_eq!(of.failures(), 0);
}

/// Where the clock is certainly wrong, a code of the phone is 503 `clock-wrong` and takes no place, and a recovery code
/// works. Break: the clock is asked after the place is taken.
#[tokio::test]
async fn a_wrong_clock_judges_no_code_of_a_phone() {
    let mut of = Coded::new();
    let later = SystemTime::now() + Duration::from_secs(10 * 24 * 60 * 60);
    let gate = tadoru_core::ClockGate::new(later, Instant::now(), Duration::from_secs(60));
    of.state.clock = Some(Arc::new(gate));
    of.router = crate::testing::router(of.state.clone(), crate::Door::Socket);
    let wrong_clock = StatusCode::SERVICE_UNAVAILABLE;
    for _ in 0..4 {
        for (name, _, request) in of.uses(PASSWORD, Some(&code(0))) {
            let answer = of.ask(request).await;
            assert!(
                is(&answer, wrong_clock, "clock-wrong"),
                "{name}: {answer:?}"
            );
        }
    }
    assert_eq!(of.failures(), 0);
    let answer = of.ask(Coded::login(PASSWORD, Some(&recovery_text()))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// A seed that does not open answers as a wrong code and counts, the log says why, and a recovery code works.
/// Break: the account counts as one with no factor.
#[tokio::test]
async fn a_seed_that_does_not_open_leaves_the_recovery_code() {
    let mut of = Coded::with_key(false);
    for (name, _, request) in of.uses(PASSWORD, Some(&code(0))) {
        let answer = of.ask(request).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{name}: {answer:?}");
    }
    let tester = of.state.auth.account(&of.tester).unwrap().unwrap();
    let begin = || {
        let codes = &of.state.attempts.codes;
        codes.begin(&of.tester, &tester.mark, Instant::now())
    };
    let free: Vec<_> = (0..7).map(|_| begin().unwrap()).collect();
    assert!(begin().is_err(), "the three codes count");
    free.into_iter().for_each(Place::given_back);
    // On this thread, because the capture hears no other one.
    let (kept, _logging) = crate::testing::capture();
    let typed = crate::routes::code::read(Some(code(0))).ok().unwrap();
    crate::routes::code::Judge::new(&of.state, typed).judge(&tester);
    assert!(kept.text().contains("does not open"), "{}", kept.text());
    let answer = of.ask(Coded::login(PASSWORD, Some(&recovery_text()))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// No act that the password alone opens gives the account a new mark, and only a new mark clears the count of the
/// wrong codes: a login, a new token, a new own password and each way to an administrator, by a session of before
/// too. With the code, the way is open. Break: one of the ways takes the proof with no code.
#[tokio::test]
async fn the_password_alone_moves_no_mark() {
    let mut of = Coded::new();
    let mark = of.mark();
    let before = of.all();
    for (name, _, request) in of.uses(PASSWORD, None) {
        let answer = of.ask(request).await;
        assert!(is(&answer, NEEDED.0, NEEDED.1), "{name}: {answer:?}");
    }
    let ways = ways(&of.before);
    for (method, path, body) in &ways {
        let mut body = body.clone();
        body["proof"] = proof(PASSWORD, None);
        let request = with_body(of.sessions.pop().unwrap(), method, path, &body.to_string());
        let answer = of.ask(request).await;
        assert!(
            is(&answer, NEEDED.0, NEEDED.1),
            "{method} {path}: {answer:?}"
        );
        assert_eq!(
            setting(&answer.1).as_deref(),
            Some("proof"),
            "{method} {path}"
        );
    }
    assert!(of.mark() == mark, "the mark moved");
    assert_eq!(of.all(), before);

    let (method, path, mut body) = ways.into_iter().nth(2).unwrap();
    body["proof"] = proof(PASSWORD, Some(&code(0)));
    let request = with_body(of.sessions.pop().unwrap(), method, &path, &body.to_string());
    let answer = of.ask(request).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// A change that is refused after its proof gives the code back and its place in the count, so the same code is good
/// for the corrected request, and the wrong codes of before stay in the count. Break: the refusal commits.
#[tokio::test]
async fn a_refused_change_gives_the_code_back() {
    let mut of = Coded::new();
    for _ in 0..9 {
        let answer = of.ask(Coded::login(PASSWORD, Some(&wrong_code()))).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
    }
    let text = code(0);
    let path = format!("/api/accounts/{}", of.before.bob);
    for (name, status) in [("tester", StatusCode::CONFLICT), ("robert", StatusCode::OK)] {
        let body = json!({"role": "admin", "name": name, "proof": proof(PASSWORD, Some(&text))});
        let session = of.sessions.pop().unwrap();
        let answer = of
            .ask(with_body(session, "PATCH", &path, &body.to_string()))
            .await;
        assert_eq!(answer.0, status, "{name}: {answer:?}");
        // The tenth place is free after each, because neither code was wrong.
        let tester = of.state.auth.account(&of.tester).unwrap().unwrap();
        let place = of
            .state
            .attempts
            .codes
            .begin(&of.tester, &tester.mark, Instant::now());
        place.unwrap().given_back();
    }
}

/// A factor that comes on while the right password waits for its hash asks for a code. Break: judge by the read of
/// before the hash.
#[tokio::test]
async fn a_factor_that_comes_on_during_the_hash_asks_for_the_code() {
    let (_dir, state, router) = door();
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    hooks::after_the_second_ask(&tester.clone(), move |store| {
        let key = Arc::new(state::SealKey::generate().unwrap());
        super::second_factor::factor_under(store, key, true);
    });
    let answer = call(&router, Coded::login(PASSWORD, None)).await;
    assert!(is(&answer, NEEDED.0, NEEDED.1), "{answer:?}");
}
