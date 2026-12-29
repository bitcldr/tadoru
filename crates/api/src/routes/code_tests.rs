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
        Self::made(opens, true)
    }

    /// `has_factor` says whether the tester has the factor and its recovery code.
    fn made(opens: bool, has_factor: bool) -> Self {
        let (dir, state, _) = door();
        Self::over(dir, state, opens, has_factor)
    }

    /// The tester with the factor over `state`, where the tester is an administrator.
    fn on(dir: tempfile::TempDir, state: crate::ApiState, opens: bool) -> Self {
        Self::over(dir, state, opens, true)
    }

    fn over(
        dir: tempfile::TempDir,
        mut state: crate::ApiState,
        opens: bool,
        has_factor: bool,
    ) -> Self {
        let key = Arc::new(state::SealKey::generate().unwrap());
        if opens {
            let key = Arc::clone(&key);
            state.seal_key = Some(crate::SealKeyNow::new(move || Some(Arc::clone(&key))));
        }
        let before = town(&state);
        let sessions = (0..20).map(|_| person(&state.auth)).collect();
        let tester = state.auth.account_named("tester").unwrap().unwrap().id;
        if has_factor {
            super::second_factor::factor_under(&state.auth, key, true);
            state::auth::testing::put_recovery_code(&state.auth, &tester, &recovery()).unwrap();
        }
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

    /// A new token of the account `account`, which the tester makes as an administrator.
    fn token_for(&mut self, account: &str, code: Option<&str>) -> Request<Body> {
        let body = json!({"proof": proof(PASSWORD, code)}).to_string();
        let path = format!("/api/accounts/{account}/tokens");
        with_body(self.sessions.pop().unwrap(), "POST", &path, &body)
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

    /// How many wrong codes of a phone count for the tester now.
    fn charged(&self) -> usize {
        let mark = self.mark();
        let codes = &self.state.attempts.codes;
        let free: Vec<_> =
            std::iter::from_fn(|| codes.begin(&self.tester, &mark, Instant::now()).ok()).collect();
        let charged = crate::auth::codes::WRONG_CODES - free.len();
        free.into_iter().for_each(Place::given_back);
        charged
    }

    /// The wrong codes since the last good one, for each account that has ten or more.
    fn wrong_codes(&self) -> Vec<u32> {
        let guessed = self.state.attempts.codes.guessed();
        guessed.into_iter().map(|one| one.2).collect()
    }

    /// `count` wrong codes of a day before, so none of them counts in the last 24 hours, and all since the last good
    /// one.
    fn wrong_yesterday(&self, count: u32) {
        let (mark, then) = (self.mark(), Instant::now());
        let codes = &self.state.attempts.codes;
        for _ in 0..count {
            codes.begin(&self.tester, &mark, then).unwrap().wrong();
        }
        let now = then + crate::auth::codes::WINDOW;
        codes.begin(&self.tester, &mark, now).unwrap().given_back();
        let guessed: &[u32] = if count < 10 { &[] } else { &[count] };
        assert_eq!((self.charged(), &self.wrong_codes()[..]), (0, guessed));
    }

    /// Run each read on a thread of its own, as the server does, with `budget` for those of one request.
    fn reads_on_threads(&mut self, budget: Duration) {
        self.state.auth_reads = Arc::new(crate::auth::Reads::new(4, budget));
        self.router = crate::testing::router(self.state.clone(), crate::Door::Socket);
    }

    /// Send `request` in a task of its own, for a request that ends before its answer.
    fn send(&self, request: Request<Body>) -> tokio::task::JoinHandle<(StatusCode, String)> {
        let router = self.router.clone();
        tokio::spawn(async move { call(&router, request).await })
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
/// `code-wrong` and counts as a wrong code. For two logins, two proofs, a login with a proof, and two tokens of
/// another account.
/// Break: the write does not ask whether the code was used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_code_is_good_for_one_of_two_requests() {
    for logins in 0..4 {
        let mut of = Coded::new();
        let bob = of.before.bob.clone();
        let text = code(0);
        let requests: Vec<_> = (0..2)
            .map(|n| match n < logins {
                _ if logins == 3 => of.token_for(&bob, Some(&text)),
                true => Coded::login(PASSWORD, Some(&text)),
                false => of.token(PASSWORD, Some(&text)),
            })
            .collect();
        let judged = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..2 {
            let judged = Arc::clone(&judged);
            hooks::after_the_judge(&of.tester, move |_| {
                judged.fetch_add(1, Ordering::SeqCst);
                let late = Instant::now() + Duration::from_secs(10);
                while judged.load(Ordering::SeqCst) < 2 && Instant::now() < late {
                    std::thread::sleep(Duration::from_millis(1));
                }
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
        assert_eq!(judged.load(Ordering::SeqCst), 2, "{logins}");
        assert_eq!(
            of.charged(),
            1,
            "{logins}: the used code counts as a wrong one"
        );
    }
}

/// A request that ends after its code was judged leaves the refusal: the tenth wrong code of the phone writes its row
/// in the audit, and a wrong recovery code is a failed login. Break: the request writes the refusal.
#[tokio::test]
async fn a_refusal_counts_where_the_request_ended() {
    let wrong_recovery = RecoveryCode::new([6; RecoveryCode::LEN]).text();
    for typed in [wrong_code(), wrong_recovery.expose().to_string()] {
        let mut of = Coded::new();
        of.reads_on_threads(Duration::from_secs(30));
        let is_phone = typed.len() == 6;
        for _ in 0..9 {
            let codes = &of.state.attempts.codes;
            let place = codes.begin(&of.tester, &of.mark(), Instant::now());
            place.unwrap().wrong();
        }
        let (judged, is_judged) = std::sync::mpsc::channel();
        let (go, waiting) = std::sync::mpsc::channel::<()>();
        hooks::after_the_judge(&of.tester, move |_| {
            judged.send(()).unwrap();
            let _ = waiting.recv_timeout(Duration::from_secs(10));
        });
        let request = of.token(PASSWORD, Some(&typed));
        let asked = of.send(request);
        let long = Duration::from_secs(10);
        assert!(crate::testing::within(long, || is_judged.try_recv().is_ok()).await);
        asked.abort();
        assert!(asked.await.unwrap_err().is_cancelled());
        go.send(()).unwrap();
        let counted = crate::testing::within(long, || match is_phone {
            true => {
                let acts = of.state.auth.session_acts(100).unwrap();
                acts.iter().any(|act| act.action == "codes-guessed")
            }
            false => of.failures() == 1,
        });
        assert!(counted.await, "phone: {is_phone}");
    }
}

/// Hold the lock of `store` on a thread of its own, until the sender that this gives is dropped. A write takes that
/// lock before its place in the write queue of the process, so it stops this server alone. A held lock of the
/// state file would keep that place, and every other test of the process would wait for it.
fn store_held(store: &Arc<state::AuthStore>) -> std::sync::mpsc::Sender<()> {
    let store = Arc::clone(store);
    let (free, freed) = std::sync::mpsc::channel::<()>();
    let (holds, is_held) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _held = state::auth::testing::hold(&store);
        holds.send(()).unwrap();
        let _ = freed.recv_timeout(Duration::from_secs(10));
    });
    is_held.recv_timeout(Duration::from_secs(10)).unwrap();
    free
}

/// A request that ends while its write runs leaves the code settled: a good one clears the wrong ones since the last
/// good one, and one that another request used first counts as a wrong one and raises the alarm of the tenth.
/// Breaks, each alone: the request settles the code. The refusal of the write raises no alarm.
#[tokio::test]
async fn a_code_is_settled_where_the_request_ended() {
    for (used, other) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut of = Coded::new();
        let bob = of.before.bob.clone();
        of.reads_on_threads(Duration::from_secs(30));
        // One more wrong code is the tenth then. A good one clears ten.
        of.wrong_yesterday(if used { 9 } else { 10 });
        let typed = code(0);
        let key = of.state.seal_key.as_ref().unwrap().get();
        let (tester, mark, text) = (of.tester.clone(), of.mark(), typed.clone());
        let (judged, is_judged) = std::sync::mpsc::channel();
        let (go, waiting) = std::sync::mpsc::channel::<()>();
        hooks::after_the_judge(&of.tester, move |store| {
            if used {
                let now = UnixSeconds::new(now_seconds());
                let first = tadoru_core::totp::LoginCode::parse(&text).unwrap();
                let first = store.check_code(&tester, &first, key.as_deref(), now);
                let Some(state::CodeVerdict::Right(first)) = first.unwrap() else {
                    panic!("the code is not right");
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
                let first = store.start_session(&session, stands, None);
                assert!(first.unwrap().is_done());
            }
            judged.send(()).unwrap();
            let _ = waiting.recv_timeout(Duration::from_secs(10));
        });
        let request = match other {
            true => of.token_for(&bob, Some(&typed)),
            false => of.token(PASSWORD, Some(&typed)),
        };
        let asked = of.send(request);
        let long = Duration::from_secs(10);
        assert!(crate::testing::within(long, || is_judged.try_recv().is_ok()).await);
        let held = store_held(&of.state.auth);
        go.send(()).unwrap();
        // The write comes to the lock in this time. No write can end before the lock is free, so the request ends
        // first in each case.
        tokio::time::sleep(Duration::from_millis(100)).await;
        asked.abort();
        assert!(asked.await.unwrap_err().is_cancelled());
        drop(held);
        let settled = crate::testing::within(long, || match used {
            // A code that is not settled holds a place too, so the place alone does not say that it is wrong.
            true => of.wrong_codes() == [10],
            false => of.wrong_codes().is_empty(),
        });
        assert!(settled.await, "used: {used}, for another account: {other}");
        assert_eq!(
            of.charged(),
            usize::from(used),
            "for another account: {other}"
        );
        // A used code that is the tenth wrong one writes one row at once, and not at the next login. Before a good
        // one, the ten of the day before owe their row.
        if used {
            let rows = || {
                let acts = of.state.auth.session_acts(100).unwrap();
                let rows = acts.iter().filter(|act| act.action == "codes-guessed");
                rows.count()
            };
            let came = crate::testing::within(long, || rows() > 0).await;
            assert!(came, "for another account: {other}");
            assert_eq!(rows(), 1, "for another account: {other}");
        }
        assert_eq!(
            of.state.auth.tokens().unwrap().len(),
            1 + usize::from(!used)
        );
    }
}

/// The read of the judge has the budget of the other reads of its request. One that comes too late answers
/// `accounts-busy`, and no session, no token and no password is written after it. Break: the judge reads the store
/// past the places of the reads.
#[tokio::test]
async fn a_judge_that_is_late_writes_nothing() {
    for turn in 0..3 {
        let mut of = Coded::new();
        of.reads_on_threads(Duration::from_secs(1));
        let reads = Arc::clone(&of.state.auth_reads);
        // A login reads its rights between the hash and the judge.
        let next = if turn == 0 { 2 } else { 1 };
        let (stop, stopped) = std::sync::mpsc::channel();
        hooks::after_the_second_ask(&of.tester, move |_| {
            let started = reads.started.load(Ordering::SeqCst);
            stop.send(reads.stop_at(started + next)).unwrap();
        });
        let (name, _, request) = of
            .uses(PASSWORD, Some(&code(0)))
            .into_iter()
            .nth(turn)
            .unwrap();
        let before = of.all();
        let answer = of.ask(request).await;
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, busy, "accounts-busy"), "{name}: {answer:?}");
        let (arrived, go) = stopped.recv().unwrap();
        arrived.try_recv().expect("the judge did not read");
        drop(go);
        let free = || of.state.auth_reads.free() == 4;
        assert!(crate::testing::within(Duration::from_secs(10), free).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(of.all(), before, "{name}");
        assert_eq!(of.charged(), 0, "{name}");
    }
}

/// A store that does not answer gives the judge no word on the factor, with a code or with none. It says so, and never
/// that the account has no factor, although the write asks again. Break: an error of the store is no factor.
#[tokio::test]
async fn a_judge_whose_store_does_not_answer_says_so() {
    let of = Coded::new();
    let tester = of.state.auth.account(&of.tester).unwrap().unwrap();
    let root = of._dir.path().join("state");
    state::auth::testing::break_table(&root, "second_factors").unwrap();
    for typed in [None, Some(code(0)), Some(recovery_text())] {
        let kind = typed.as_ref().map(String::len);
        let typed = typed.and_then(|text| tadoru_core::totp::LoginCode::parse(&text));
        assert_eq!(typed.is_some(), kind.is_some());
        let judge = crate::routes::code::Judge::new(&of.state, typed);
        let judged = judge.judged(&of.state, &tester).await;
        assert!(
            matches!(judged, Ok(crate::routes::code::Judged::Unread)),
            "a code of {kind:?} characters"
        );
    }
    assert_eq!(of.charged(), 0);
}

/// The key that opens the seed can come while the password is hashed, as it does with the first factor of a server.
/// Break: ask for the key before the hash.
#[tokio::test]
async fn a_key_that_comes_during_the_hash_opens_the_seed() {
    for turn in 0..3 {
        let mut of = Coded::new();
        let key = of.state.seal_key.as_ref().unwrap().get();
        let made = Arc::new(std::sync::Mutex::new(None));
        let now = Arc::clone(&made);
        of.state.seal_key = Some(crate::SealKeyNow::new(move || now.lock().unwrap().clone()));
        of.router = crate::testing::router(of.state.clone(), crate::Door::Socket);
        hooks::after_the_second_ask(&of.tester, move |_| *made.lock().unwrap() = key);
        let (name, _, request) = of
            .uses(PASSWORD, Some(&code(0)))
            .into_iter()
            .nth(turn)
            .unwrap();
        let answer = of.ask(request).await;
        assert_eq!(answer.0, StatusCode::OK, "{name}: {answer:?}");
    }
}

/// The line of a wrong code says where it came from, for a code of the phone and a recovery code, on each door. It has
/// no text of the code. Break: a line with the account alone.
#[tokio::test]
async fn the_line_of_a_wrong_code_says_where_it_came_from() {
    let mut of = Coded::new();
    let (kept, _logging) = crate::testing::capture();
    let network = crate::testing::router(of.state.clone(), crate::Door::Api);
    let recovery = RecoveryCode::new([6; RecoveryCode::LEN]).text();
    let recovery = recovery.expose().to_string();
    let phone = wrong_code();
    for typed in [&phone, &recovery] {
        let answer = call(&network, Coded::login(PASSWORD, Some(typed))).await;
        assert!(is(&answer, NOT_RIGHT.0, NOT_RIGHT.1), "{answer:?}");
        for (_, _, request) in of.uses(PASSWORD, Some(typed)) {
            of.ask(request).await;
        }
    }
    let log = kept.text();
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("came with the right password"))
        .collect();
    assert_eq!(lines.len(), 8, "{log}");
    let of_door = |door: &str| lines.iter().filter(|line| line.contains(door)).count();
    assert_eq!(of_door("door=Api client=192.0.2.9 "), 2, "{log}");
    assert_eq!(of_door("door=Socket "), 6, "{log}");
    for typed in [&phone, &recovery] {
        assert!(!log.contains(typed.as_str()), "{log}");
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
    auth.remove_account(&of.before.bob, state::Vouch::Host, &by, now)
        .unwrap();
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
    assert_eq!(of.charged(), 0);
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
    assert_eq!(of.charged(), 0);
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
    let mut of = Coded::new();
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
    for (name, field, request) in of.uses(PASSWORD, Some("12345")) {
        let answer = of.ask(request).await;
        let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
        assert!(
            is(&answer, unprocessable, "invalid-code"),
            "{name}: {answer:?}"
        );
        let field = field.unwrap_or("code");
        assert_eq!(setting(&answer.1).as_deref(), Some(field), "{name}");
    }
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
    let (kept, _logging) = crate::testing::capture();
    let typed = crate::routes::code::read(Some(tadoru_core::Secret::new(code(0))), "code")
        .ok()
        .unwrap();
    let judge = crate::routes::code::Judge::new(&of.state, typed);
    let judged = judge.judged(&of.state, &tester).await;
    assert!(judged.is_ok());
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

/// The token of another account takes the code of its maker. No code and a wrong one are refused by name. A refusal of
/// the write gives the code back, so the same one is good for the corrected request, and it works once.
/// Break: the refusal commits.
#[tokio::test]
async fn a_token_for_another_account_takes_the_code_of_its_maker() {
    let mut of = Coded::new();
    let (bob, text) = (of.before.bob.clone(), code(0));
    for (typed, name) in [(None, NEEDED.1), (Some(wrong_code()), NOT_RIGHT.1)] {
        let request = of.token_for(&bob, typed.as_deref());
        let answer = of.ask(request).await;
        assert!(is(&answer, StatusCode::UNAUTHORIZED, name), "{answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), Some("proof"));
    }
    assert_eq!(of.charged(), 1);
    let tokens = of.state.auth.tokens().unwrap().len();
    for (account, status) in [
        ("0000000000000000", StatusCode::NOT_FOUND),
        (bob.as_str(), StatusCode::OK),
        (bob.as_str(), StatusCode::UNAUTHORIZED),
    ] {
        let request = of.token_for(account, Some(&text));
        let answer = of.ask(request).await;
        assert_eq!(answer.0, status, "{answer:?}");
    }
    // The used code of the last request is a wrong one.
    assert_eq!(of.charged(), 2);
    assert_eq!(of.state.auth.tokens().unwrap().len(), tokens + 1);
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

#[path = "factor_routes_tests.rs"]
mod factor_routes;

#[path = "rehash_tests.rs"]
mod rehash;

#[path = "proved_change_tests.rs"]
mod proved_change;
