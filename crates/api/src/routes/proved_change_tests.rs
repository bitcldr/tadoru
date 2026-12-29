//! A change of who signs in, with its proof in the header `Tadoru-Proof`: which ones need it, what each refusal
//! leaves, and that a repeat needs none.

use std::sync::atomic::Ordering;

use axum::http::request::Builder;
use base64::Engine as _;

use super::*;
use crate::testing::Hold;

#[path = "proved_change_secret_tests.rs"]
mod secret;
#[path = "sign_in_groups_tests.rs"]
mod sign_in_groups;
#[path = "sign_in_settings_tests.rs"]
mod sign_in_settings;

const URL: &str = r#"{"console_url":"https://dns.example.com"}"#;
const FILE: &str = "sign-in.toml";

/// The value of the header for this password and code.
fn header(password: &str, code: Option<&str>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(proof(password, code).to_string())
}

/// A server with a revision before the one that runs. The two differ in `sign-in.toml` alone.
struct Changes {
    of: Coded,
    old: u64,
    new: u64,
}

/// What a refusal must leave: the revision, the rows of the ledger and the accounts.
type Kept = (u64, usize, String);

impl Changes {
    fn new() -> Self {
        Self::on(Coded::new())
    }

    fn on(of: Coded) -> Self {
        let mut made = Self { of, old: 0, new: 0 };
        made.old = made.submit("old", FILE, "outside_login_days = 9\n");
        made.new = made.submit("new", FILE, "outside_login_days = 8\n");
        made
    }

    /// A change of the host.
    fn submit(&self, name: &str, path: &str, content: &str) -> u64 {
        let by = crate::auth::Caller::local(crate::Local {
            uid: 998,
            pid: None,
        });
        let payload = config::Payload::ReplaceFile {
            path: path.into(),
            content: content.into(),
        };
        let command = by.command(config::CommandId::new(name).unwrap(), None, payload);
        let made = self.of.state.config.submit(command, UnixSeconds::new(200));
        made.unwrap().revision.value()
    }

    /// Each protected change: its name, its method, its path, its content type and its body.
    fn each(&self) -> [(&'static str, String, &'static str, &'static str); 3] {
        [
            ("PATCH", "/api/node".into(), "application/json", URL),
            (
                "PUT",
                "/api/node".into(),
                "text/plain",
                "console_url = \"https://dns.example.com\"\n",
            ),
            (
                "POST",
                format!("/api/revisions/{}/rollback", self.old),
                "application/json",
                "",
            ),
        ]
    }

    /// The change `at` of [`Changes::each`], by the next session of the tester.
    fn change(&mut self, at: usize, key: Option<&str>, header: Option<&str>) -> Request<Body> {
        let session = self.of.sessions.pop().unwrap();
        let (method, path, kind, body) = self.each()[at].clone();
        by(session, (method, &path, kind, body), key, header)
    }

    /// `PATCH /api/node` with `body`, by the next session of the tester.
    fn node(&mut self, body: &str, key: Option<&str>, header: Option<&str>) -> Request<Body> {
        let session = self.of.sessions.pop().unwrap();
        by(
            session,
            ("PATCH", "/api/node", "application/json", body),
            key,
            header,
        )
    }

    async fn ask(&self, request: Request<Body>) -> (StatusCode, String) {
        self.of.ask(request).await
    }

    /// The answer while the applier is held. It comes at once, and a server that waits for the applier there fails
    /// the test after a time.
    async fn ask_under(&self, _held: &Held, request: Request<Body>) -> (StatusCode, String) {
        let answer = tokio::time::timeout(Duration::from_secs(20), self.ask(request)).await;
        answer.expect("an answer that does not wait for the applier")
    }

    fn revision(&self) -> u64 {
        self.of.state.live.revision().value()
    }

    fn rows(&self) -> usize {
        let rows = self.of.state.config.audit(UnixSeconds::new(0), 100);
        rows.unwrap().len()
    }

    fn kept(&self) -> Kept {
        (self.revision(), self.rows(), self.of.kept())
    }

    /// The tester gets the role `role` from the host.
    fn becomes(&self, role: Role) {
        becomes(&self.of.state.auth, &self.of.tester, role);
    }
}

fn becomes(auth: &state::AuthStore, tester: &str, role: Role) {
    let now = UnixSeconds::new(now_seconds());
    let by = Acting::cli("test", "test");
    // Another administrator, because a server keeps one.
    let _ = auth.create_account(
        "second",
        Role::Admin,
        None,
        Some(crate::testing::verifier()),
        state::Vouch::Host,
        &by,
        now,
    );
    let change = state::Change {
        role: Some(role),
        ..state::Change::default()
    };
    let changed = auth.change_account(tester, &change, state::Vouch::Host, &by, now);
    assert!(changed.is_ok(), "{changed:?}");
}

fn by(
    builder: Builder,
    (method, path, kind, body): (&str, &str, &str, &str),
    key: Option<&str>,
    header: Option<&str>,
) -> Request<Body> {
    let mut builder = builder
        .method(method)
        .uri(path)
        .header("content-type", kind);
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    if let Some(header) = header {
        builder = builder.header("Tadoru-Proof", header);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

/// The applier waits until this goes, also where a test fails, because the runtime ends only once no thread waits.
struct Held(Arc<Hold>);

impl Held {
    fn new(hold: &Arc<Hold>) -> Self {
        hold.held.store(true, Ordering::SeqCst);
        Self(Arc::clone(hold))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.held.store(false, Ordering::SeqCst);
    }
}

const PROOF_NEEDED: (StatusCode, &str) = (StatusCode::FORBIDDEN, "proof-needed");
const WRITING: (StatusCode, &str) = (StatusCode::SERVICE_UNAVAILABLE, "still-writing");

/// Each way to change who signs in is 403 with no proof, for a session and for a token, and it lands with one. A
/// refusal leaves the revision, the ledger and the accounts. A change of another key of the file needs none, and
/// neither does the socket. Break: the need comes from the names of the payload alone, so a rollback passes.
#[tokio::test]
async fn each_way_to_change_who_signs_in_needs_the_proof() {
    for at in 0..3 {
        for typed in [code(0), recovery_text()] {
            let mut changes = Changes::new();
            let before = changes.kept();
            let bare = changes.change(at, None, None);
            let answer = changes.ask(bare).await;
            assert!(
                is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1),
                "{at} {answer:?}"
            );
            assert_eq!(setting(&answer.1).as_deref(), Some("proof"), "{at}");
            assert!(answer.1.contains("Tadoru-Proof"), "{answer:?}");

            let good = header(PASSWORD, Some(&typed));
            for shown in [None, Some(good.as_str())] {
                let (method, path, kind, body) = changes.each()[at].clone();
                let token = by(signed(), (method, &path, kind, body), None, shown);
                let answer = changes.ask(token).await;
                assert!(
                    is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1),
                    "{at} {answer:?}"
                );
                assert!(answer.1.contains("API token"), "{answer:?}");
            }
            assert_eq!(changes.kept(), before, "{at}");

            let proven = changes.change(at, None, Some(&good));
            let answer = changes.ask(proven).await;
            assert_eq!(answer.0, StatusCode::OK, "{at} {answer:?}");
            assert_eq!(changes.revision(), changes.new + 1, "{at}");
        }
    }
    let mut changes = Changes::new();
    for body in [r#"{"udp_workers":3}"#, r#"{"udp_workers":4}"#] {
        let bare = changes.node(body, None, None);
        let answer = changes.ask(bare).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
}

/// An operator with a right proof changes an ordinary key and not `console_url`, and the refusal uses no code up.
/// Break: the use of the proof asks each person for the role `admin`.
#[tokio::test]
async fn an_operator_with_a_proof_stays_an_operator() {
    let mut changes = Changes::new();
    changes.becomes(Role::Operator);
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let before = changes.kept();
    let protected = changes.node(URL, None, Some(&good));
    let answer = changes.ask(protected).await;
    assert!(
        is(&answer, StatusCode::FORBIDDEN, "not-permitted"),
        "{answer:?}"
    );
    assert_eq!(changes.kept(), before);
    let ordinary = changes.node(r#"{"udp_workers":3}"#, None, Some(&good));
    let answer = changes.ask(ordinary).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(!changes.of.is_good(&typed));
}

/// The same key again gets the answer of the first try with no header and with the code that was used, and it counts
/// nothing. Another key, and another body with the key, are changes of their own. Breaks: the stored answer comes
/// after the proof; the stored answer asks for the proof; the id leaves the account out.
#[tokio::test]
async fn the_same_key_needs_no_second_proof() {
    for at in 0..3 {
        let mut changes = Changes::new();
        let used = header(PASSWORD, Some(&code(0)));
        let first = changes.change(at, Some("k1"), Some(&used));
        let first = changes.ask(first).await;
        assert_eq!(first.0, StatusCode::OK, "{first:?}");
        let kept = changes.kept();
        for shown in [None, Some(used.as_str()), Some(&header(WRONG, None))] {
            let again = changes.change(at, Some("k1"), shown);
            let again = changes.ask(again).await;
            assert_eq!(again.0, StatusCode::OK, "{again:?}");
            let revision =
                |answer: &str| serde_json::from_str::<Value>(answer).unwrap()["revision"].clone();
            assert_eq!(revision(&again.1), revision(&first.1));
        }
        assert_eq!(changes.kept(), kept);
        assert_eq!((changes.of.failures(), changes.of.charged()), (0, 0));

        let other = changes.node(
            r#"{"console_url":"https://ns.example.com"}"#,
            Some("k1"),
            None,
        );
        let answer = changes.ask(other).await;
        assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
    }
}

/// A key of one person says nothing to another one. A request with no key gets no answer of before with no proof,
/// and a second try after a failed one is judged again. Break: the stored answer is looked up with no key.
#[tokio::test]
async fn nobody_gets_the_answer_of_another_person() {
    let mut changes = Changes::new();
    let good = header(PASSWORD, Some(&code(0)));
    let tag = format!("\"{}\"", tag_of(&changes).await);
    let mut first = changes.node(URL, None, Some(&good));
    first.headers_mut().insert("if-match", tag.parse().unwrap());
    let answer = changes.ask(first).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    // Another value again, so the same change by another person is a change.
    changes.submit("back", "node.toml", "");
    let kept = changes.kept();

    let bob = changes.of.before.bob.clone();
    becomes(&changes.of.state.auth, &bob, Role::Admin);
    for key in [None, Some("k1")] {
        let session = changes.of.session_of(&bob, now_seconds() + 600);
        let mut theirs = by(
            session,
            ("PATCH", "/api/node", "application/json", URL),
            key,
            None,
        );
        if key.is_none() {
            theirs
                .headers_mut()
                .insert("if-match", tag.parse().unwrap());
        }
        let answer = changes.ask(theirs).await;
        assert!(
            is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1),
            "{key:?} {answer:?}"
        );
    }
    assert_eq!((changes.revision(), changes.rows()), (kept.0, kept.1));
}

/// The tag of the running revision, without its quotes.
async fn tag_of(changes: &Changes) -> String {
    let request = signed().uri("/api/node").body(Body::empty()).unwrap();
    let answer = changes.of.router.clone().oneshot(request).await.unwrap();
    let tag = answer.headers()["etag"].to_str().unwrap();
    tag.trim_matches('"').to_owned()
}

/// While a change waits for the applier with its code used, the same key gets `still-writing`, with a proof and
/// without one, and no proof is judged. The client of the first one can go away. After the end, the key gets the
/// answer, and the place is free. Breaks: the place is taken after the look; it goes back with the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeat_waits_for_the_first_try() {
    for goes_away in [false, true] {
        let hold = Arc::new(Hold::default());
        let (dir, state, _, _, _) = crate::testing::served_holding(Role::Admin, Arc::clone(&hold));
        let mut changes = Changes::on(Coded::on(dir, state, true));
        let entered = hold.entered.load(Ordering::SeqCst);
        let held = Held::new(&hold);
        let used = header(PASSWORD, Some(&code(0)));
        let first = changes.node(URL, Some("k1"), Some(&used));
        let first = changes.of.send(first);
        let waits = crate::testing::within(Duration::from_secs(20), || {
            hold.entered.load(Ordering::SeqCst) > entered
        });
        assert!(waits.await, "the change did not reach the applier");
        if goes_away {
            first.abort();
        }
        for shown in [None, Some(used.as_str()), Some(&header(WRONG, None))] {
            let again = changes.node(URL, Some("k1"), shown);
            let answer = changes.ask_under(&held, again).await;
            assert!(is(&answer, WRITING.0, WRITING.1), "{answer:?}");
        }
        assert_eq!((changes.of.failures(), changes.of.charged()), (0, 0));
        drop(held);
        if !goes_away {
            assert_eq!(first.await.unwrap().0, StatusCode::OK);
        }
        let done = changes.new + 1;
        let live = Arc::clone(&changes.of.state.live);
        let ends = crate::testing::within(Duration::from_secs(20), || live.revision() == done);
        assert!(ends.await, "the change did not land");
        let running = Arc::clone(changes.of.state.bodies.running());
        let free = crate::testing::within(Duration::from_secs(20), || running.count() == 0);
        assert!(free.await, "the place did not come back");
        let again = changes.node(URL, Some("k1"), None);
        let answer = changes.ask(again).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
}

/// The first try had no proof and has no end yet, so no place says that it runs and the ledger does. A repeat with a
/// proof gets `still-writing` and keeps its code. One with no proof waits for its turn and gets the answer. Break: an
/// unfinished row counts as no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_try_with_no_proof_keeps_the_code_of_its_repeat() {
    let hold = Arc::new(Hold::default());
    let (dir, state, _, _, _) = crate::testing::served_holding(Role::Admin, Arc::clone(&hold));
    let mut changes = Changes::on(Coded::on(dir, state, true));
    let entered = hold.entered.load(Ordering::SeqCst);
    let held = Held::new(&hold);
    let body = r#"{"udp_workers":3}"#;
    let first = changes.node(body, Some("k1"), None);
    let first = changes.of.send(first);
    let waits = crate::testing::within(Duration::from_secs(20), || {
        hold.entered.load(Ordering::SeqCst) > entered
    });
    assert!(waits.await, "the change did not reach the applier");
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let shown = changes.node(body, Some("k1"), Some(&good));
    let answer = changes.ask_under(&held, shown).await;
    assert!(is(&answer, WRITING.0, WRITING.1), "{answer:?}");
    let bare = changes.node(body, Some("k1"), None);
    let bare = changes.of.send(bare);
    drop(held);
    for sent in [first, bare] {
        let answer = sent.await.unwrap();
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
    assert_eq!(changes.revision(), changes.new + 1);
    assert!(changes.of.is_good(&typed));
}

/// A first try with no proof waits behind another change, so it has no row when its repeat comes with a proof. It
/// lands before the proof is judged. The repeat gets its answer and keeps its code. Break: no second look for a
/// stored answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_try_that_lands_late_keeps_the_code_of_its_repeat() {
    let hold = Arc::new(Hold::default());
    let (dir, state, _, _, _) = crate::testing::served_holding(Role::Admin, Arc::clone(&hold));
    let mut changes = Changes::on(Coded::on(dir, state, true));
    let writing = Arc::clone(&changes.of.state.writing);
    let taken = move || crate::WRITING_AT_ONCE - writing.available_permits();
    let entered = hold.entered.load(Ordering::SeqCst);
    let held = Held::new(&hold);
    let other = changes.node(r#"{"udp_workers":4}"#, None, None);
    let other = changes.of.send(other);
    let waits = crate::testing::within(Duration::from_secs(20), || {
        hold.entered.load(Ordering::SeqCst) > entered
    });
    assert!(waits.await, "the other change did not reach the applier");
    let body = r#"{"udp_workers":3}"#;
    let first = changes.node(body, Some("k1"), None);
    let first = changes.of.send(first);
    let waits = crate::testing::within(Duration::from_secs(20), || taken() == 2);
    assert!(waits.await, "the first try does not wait");
    let (live, both) = (Arc::clone(&changes.of.state.live), changes.new + 2);
    hooks::after_the_look(&changes.of.tester, move |_| {
        let late = Instant::now() + Duration::from_secs(20);
        while live.revision() != both && Instant::now() < late {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let again = changes.node(body, Some("k1"), Some(&good));
    let again = changes.of.send(again);
    let waits = crate::testing::within(Duration::from_secs(20), || taken() == 3);
    assert!(waits.await, "the repeat does not look");
    drop(held);
    for sent in [other, first, again] {
        let answer = sent.await.unwrap();
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
    assert_eq!(changes.revision(), both);
    assert!(changes.of.is_good(&typed));
}

/// The look at what a change needs holds a place among the changes, also after its client went away. Past the bound
/// a request gets `too-many-changes`, and one that waits gets `out-of-time`, both with no proof judged. Breaks: the
/// look takes no place; it waits with no deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_looks_of_changes_with_a_proof_have_a_bound() {
    let hold = Arc::new(Hold::default());
    let (dir, mut state, _, _, _) = crate::testing::served_holding(Role::Admin, Arc::clone(&hold));
    let server = crate::Waits::SERVER;
    state.waits = crate::Waits::of_a_test(server.body(), Duration::from_secs(2), server.request());
    let mut changes = Changes::on(Coded::on(dir, state, true));
    let writing = Arc::clone(&changes.of.state.writing);
    let taken = move || crate::WRITING_AT_ONCE - writing.available_permits();
    let entered = hold.entered.load(Ordering::SeqCst);
    let held = Held::new(&hold);
    let other = changes.node(r#"{"udp_workers":3}"#, None, None);
    let other = changes.of.send(other);
    let waits = crate::testing::within(Duration::from_secs(20), || {
        hold.entered.load(Ordering::SeqCst) > entered
    });
    assert!(waits.await, "the other change did not reach the applier");
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let stays = changes.node(URL, None, Some(&good));
    let stays = changes.of.send(stays);
    let is_second = crate::testing::within(Duration::from_secs(1), || taken() == 2);
    assert!(is_second.await, "the look has no place");
    for at in 2..crate::WRITING_AT_ONCE {
        let next = changes.node(URL, None, Some(&good));
        let next = changes.of.send(next);
        let has_place = crate::testing::within(Duration::from_secs(20), || taken() > at);
        assert!(has_place.await, "{at}");
        next.abort();
        let _ = next.await;
        assert_eq!(taken(), at + 1, "the place went with the client");
    }
    for _ in 0..3 {
        let more = changes.node(URL, None, Some(&good));
        let answer = changes.ask_under(&held, more).await;
        let full = StatusCode::SERVICE_UNAVAILABLE;
        assert!(is(&answer, full, "too-many-changes"), "{answer:?}");
    }
    let late = tokio::time::timeout(Duration::from_secs(20), stays).await;
    let late = late.expect("the look has a deadline").unwrap();
    assert!(
        is(&late, StatusCode::SERVICE_UNAVAILABLE, "out-of-time"),
        "{late:?}"
    );
    assert_eq!((changes.of.failures(), changes.of.charged()), (0, 0));
    drop(held);
    assert!(other.await.is_ok());
    let free = crate::testing::within(Duration::from_secs(20), || taken() == 0);
    assert!(free.await, "the places did not come back");
    assert!(changes.of.is_good(&typed));
}

/// A key that somebody pasted as the name of a setting is in no answer, no row and no health, also where the change
/// runs in a task of its own. The control names no setting of transfers, and its text is there. Break: the task does
/// not take the mark of the request with it.
#[tokio::test]
async fn a_pasted_key_with_a_right_proof_is_in_no_row() {
    const PASTED: &str = "tadoru-sentinel-t6b";
    for (value, shows) in [("transfer", false), ("x", true)] {
        let mut changes = Changes::new();
        let good = header(PASSWORD, Some(&recovery_text()));
        let rows = changes.rows();
        let body = format!(r#"{{"{PASTED}": "{value}"}}"#);
        let asked = changes.node(&body, Some("k1"), Some(&good));
        let answer = changes.ask(asked).await;
        assert!(answer.0.is_client_error(), "{answer:?}");
        assert_eq!(answer.1.contains(PASTED), shows, "{answer:?}");
        assert_eq!(changes.rows(), rows + 1, "the refusal has no row");
        let audit = changes.of.state.config.audit(UnixSeconds::new(0), 100);
        let audit = format!("{:?}", audit.unwrap());
        assert_eq!(audit.contains(PASTED), shows, "{audit}");
        let health = signed().uri("/api/health").body(Body::empty()).unwrap();
        let health = changes.ask(health).await;
        assert!(health.1.contains("last_failure"), "{health:?}");
        assert_eq!(health.1.contains(PASTED), shows, "{health:?}");
    }
}

/// At the bound of the places, a change with a proof gets `changes-busy` and keeps its code. A refused change gives
/// its place back.
#[tokio::test]
async fn the_bound_of_the_changes_costs_no_code() {
    let mut changes = Changes::new();
    let running = Arc::clone(changes.of.state.bodies.running());
    let typed = recovery_text();
    let wrong = changes.node(URL, Some("k0"), Some(&header(WRONG, Some(&typed))));
    assert_eq!(changes.ask(wrong).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(running.count(), 0);
    let places: Vec<_> = (0..crate::changes_running::MOST)
        .map(|at| {
            let id = config::CommandId::new(format!("c{at}")).unwrap();
            running.take(&id).unwrap()
        })
        .collect();
    let good = header(PASSWORD, Some(&typed));
    let full = changes.node(URL, Some("k1"), Some(&good));
    let answer = changes.ask(full).await;
    assert!(
        is(&answer, StatusCode::SERVICE_UNAVAILABLE, "changes-busy"),
        "{answer:?}"
    );
    drop(places);
    let now = changes.node(URL, Some("k1"), Some(&good));
    let answer = changes.ask(now).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// Two changes at once with one code: one lands, and the other is 401. A change that fails after its proof has used
/// its code. Breaks: the proof is judged and not used up; it is used up after the applier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_is_good_for_one_change() {
    let mut changes = Changes::new();
    let good = header(PASSWORD, Some(&code(0)));
    let judged = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..2 {
        let judged = Arc::clone(&judged);
        hooks::after_the_judge(&changes.of.tester, move |_| {
            judged.fetch_add(1, Ordering::SeqCst);
            let late = Instant::now() + Duration::from_secs(10);
            while judged.load(Ordering::SeqCst) < 2 && Instant::now() < late {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    }
    let first = changes.node(URL, Some("k1"), Some(&good));
    let second = changes.node(
        r#"{"console_url":"https://ns.example.com"}"#,
        Some("k2"),
        Some(&good),
    );
    let sent = [changes.of.send(first), changes.of.send(second)];
    let mut answers = Vec::new();
    for sent in sent {
        answers.push(sent.await.unwrap());
    }
    let landed = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .count();
    let used = answers
        .iter()
        .filter(|answer| is(answer, NOT_RIGHT.0, NOT_RIGHT.1))
        .count();
    assert_eq!((landed, used), (1, 1), "{answers:?}");
    assert_eq!(changes.revision(), changes.new + 1);

    let typed = recovery_text();
    let stale = header(PASSWORD, Some(&typed));
    let wrong = changes.node(r#"{"console_url":"no address"}"#, None, Some(&stale));
    let answer = changes.ask(wrong).await;
    assert_eq!(answer.0, StatusCode::UNPROCESSABLE_ENTITY, "{answer:?}");
    assert!(!changes.of.is_good(&typed));
}

/// What a person loses between the check of the proof and its use: the account, the role, the session. Each is
/// 401, with no revision and with the code kept. Breaks: the rights come from the guard; the code goes where the
/// right went.
#[tokio::test]
async fn a_right_that_went_uses_no_code() {
    for loss in 0..3 {
        let mut changes = Changes::new();
        let typed = recovery_text();
        let tester = changes.of.tester.clone();
        let session = changes.of.sessions.last().unwrap();
        let cookie = session.headers_ref().unwrap()["cookie"]
            .to_str()
            .unwrap()
            .to_owned();
        let id = cookie
            .trim_start_matches("tadoru_session=")
            .split('.')
            .next()
            .unwrap()
            .to_owned();
        hooks::after_the_judge(&changes.of.tester, move |auth| match loss {
            0 => becomes(auth, &tester, Role::Operator),
            1 => {
                becomes(auth, &tester, Role::Operator);
                becomes(auth, &tester, Role::Admin);
            }
            _ => assert!(
                auth.forget_session(&id, None, UnixSeconds::new(now_seconds()))
                    .unwrap()
            ),
        });
        let proven = changes.node(URL, Some("k1"), Some(&header(PASSWORD, Some(&typed))));
        let rows = changes.rows();
        let answer = changes.ask(proven).await;
        assert!(
            is(&answer, StatusCode::UNAUTHORIZED, "unauthenticated"),
            "{loss} {answer:?}"
        );
        assert_eq!(
            (changes.revision(), changes.rows()),
            (changes.new, rows),
            "{loss}"
        );
        assert!(changes.of.is_good(&typed), "{loss}");
    }
}

/// A header that is no proof is 400, and one on a route that takes none is 422, for who passed the guard. Who did
/// not gets the 401 of before. None of them checks a password.
#[tokio::test]
async fn a_header_with_no_use_is_refused() {
    let mut changes = Changes::new();
    let before = changes.kept();
    let good = header(PASSWORD, Some(&recovery_text()));
    let bad = changes.node(URL, None, Some("not base64!"));
    let answer = changes.ask(bad).await;
    assert!(
        is(&answer, StatusCode::BAD_REQUEST, "bad-request"),
        "{answer:?}"
    );
    let mut twice = changes.node(URL, None, Some(&good));
    twice
        .headers_mut()
        .append("tadoru-proof", good.parse().unwrap());
    let answer = changes.ask(twice).await;
    assert!(
        is(&answer, StatusCode::BAD_REQUEST, "bad-request"),
        "{answer:?}"
    );
    for (method, path) in [
        ("PATCH", "/api/server"),
        ("GET", "/api/node"),
        ("GET", "/api/health"),
    ] {
        let session = changes.of.sessions.pop().unwrap();
        let request = by(
            session,
            (method, path, "application/json", "{}"),
            None,
            Some(&good),
        );
        let answer = changes.ask(request).await;
        assert!(
            is(&answer, StatusCode::UNPROCESSABLE_ENTITY, "proof-not-taken"),
            "{answer:?}"
        );
    }
    for shown in ["not base64!", &good] {
        let nobody = by(
            Request::builder(),
            ("PATCH", "/api/node", "application/json", URL),
            None,
            Some(shown),
        );
        assert_eq!(changes.ask(nobody).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(changes.kept(), before);
    assert_eq!((changes.of.failures(), changes.of.charged()), (0, 0));
}
