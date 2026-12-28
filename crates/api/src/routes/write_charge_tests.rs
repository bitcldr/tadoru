//! A write made from a body keeps the charge of the body until the task that holds it ends, also
//! past its answer. Each test holds the lock of the applier with a change of its own, sends one
//! request, lets the deadline pass, and reads the protected budget: the bytes stay taken after the
//! `503`, and come back once the held change lets the task end. The writes of the accounts, the
//! tokens and the setup stall their task with a test hook instead, and let the timeout of the
//! request pass.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use tadoru_core::UnixSeconds;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use crate::guard::PROTECTED_BUDGET;
use crate::testing::Hold;

/// Clears the hold when the test ends, on a failure too, so no blocking task waits for ever.
struct Release(Arc<Hold>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.held.store(false, SeqCst);
    }
}

/// Run the runtime until `ready` holds, a bounded number of times. The clock is paused, and a
/// blocking task stops it from moving by itself, so this waits on the fact and not on time.
async fn until(what: &str, ready: impl Fn() -> bool) {
    for _ in 0..2000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "{what}: the state the test waits for never came");
}

/// How long a task let go by its stall may take to end. The writes of a password and the setup hash
/// a password after the stall, which an unoptimized build of a test does many times slower than a
/// release build, beside the other tests of the binary.
const TO_END: std::time::Duration = std::time::Duration::from_secs(30);

/// Run the runtime until `ready` holds, for at most [`TO_END`] of the wall clock: a wait on the end
/// of real work, which the paused clock does not measure.
async fn until_ended(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + TO_END;
    while !ready() && std::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "{what}: the task did not end within {TO_END:?}");
}

/// What a request of a case is.
struct Case {
    method: &'static str,
    path: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
    /// The type of its answer once the deadline passed.
    answer: &'static str,
}

const JSON: (&str, &str) = ("content-type", "application/json");
const TEXT: (&str, &str) = ("content-type", "text/plain");
const KEY: (&str, &str) = ("idempotency-key", "held");

const WRITING: &str = "/problems/still-writing";
const CHECKING: &str = "/problems/still-checking";

/// The writes of the settings of the four files, as JSON and as text.
const SETTINGS: &[Case] = &[
    Case {
        method: "PATCH",
        path: "/api/server",
        headers: &[JSON],
        body: r#"{"max_retries": 3}"#,
        answer: WRITING,
    },
    Case {
        method: "PUT",
        path: "/api/server",
        headers: &[TEXT],
        body: "max_retries = 3\n",
        answer: WRITING,
    },
    Case {
        method: "PATCH",
        path: "/api/node",
        headers: &[JSON],
        body: r#"{"udp_workers": 3}"#,
        answer: WRITING,
    },
    Case {
        method: "PUT",
        path: "/api/node",
        headers: &[TEXT],
        body: "udp_workers = 3\n",
        answer: WRITING,
    },
    Case {
        method: "PATCH",
        path: "/api/blocking",
        headers: &[JSON],
        body: r#"{"mode": "nxdomain"}"#,
        answer: WRITING,
    },
    Case {
        method: "PUT",
        path: "/api/blocking",
        headers: &[TEXT],
        body: "mode = \"nxdomain\"\n",
        answer: WRITING,
    },
    Case {
        method: "PATCH",
        path: "/api/clients",
        headers: &[JSON],
        body: r#"{"client": [{"name": "tv", "addresses": ["192.0.2.1"]}]}"#,
        answer: WRITING,
    },
    Case {
        method: "PUT",
        path: "/api/clients",
        headers: &[TEXT],
        body: "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.1\"]\n",
        answer: WRITING,
    },
];

/// The checks of the four files, which hold the payload of the body as a save does.
const CHECKS: &[Case] = &[
    Case {
        method: "POST",
        path: "/api/server/check",
        headers: &[JSON],
        body: r#"{"max_retries": 3}"#,
        answer: CHECKING,
    },
    Case {
        method: "POST",
        path: "/api/node/check",
        headers: &[TEXT],
        body: "udp_workers = 3\n",
        answer: CHECKING,
    },
    Case {
        method: "POST",
        path: "/api/blocking/check",
        headers: &[JSON],
        body: r#"{"mode": "nxdomain"}"#,
        answer: CHECKING,
    },
    Case {
        method: "POST",
        path: "/api/clients/check",
        headers: &[TEXT],
        body: "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.1\"]\n",
        answer: CHECKING,
    },
];

/// A new zone, a change of the settings of a zone, and two refusals under a key, which are
/// recorded with an identity made of the body: a new zone whose id is taken,
/// and a change of a zone that is not there.
const ZONES: &[Case] = &[
    Case {
        method: "POST",
        path: "/api/zones",
        headers: &[JSON],
        body: r#"{"id": "new-zone", "name": "new.test"}"#,
        answer: WRITING,
    },
    Case {
        method: "PATCH",
        path: "/api/zones/held-zone",
        headers: &[JSON],
        body: r#"{"default_ttl": 900}"#,
        answer: WRITING,
    },
    Case {
        method: "POST",
        path: "/api/zones",
        headers: &[JSON, KEY],
        body: r#"{"id": "held-zone", "name": "other.test"}"#,
        answer: WRITING,
    },
    Case {
        method: "PATCH",
        path: "/api/zones/missing-zone",
        headers: &[JSON, KEY],
        body: r#"{"default_ttl": 900}"#,
        answer: WRITING,
    },
];

/// A change of records and the merge of a zone file.
const RECORDS: &[Case] = &[
    Case {
        method: "POST",
        path: "/api/zones/held-zone/records",
        headers: &[JSON, KEY],
        body: r#"{"add": ["www.held.test. 300 IN A 192.0.2.10"]}"#,
        answer: WRITING,
    },
    Case {
        method: "POST",
        path: "/api/zones/held-zone/records/import",
        headers: &[TEXT, KEY],
        body: "www.held.test. 300 IN A 192.0.2.11\n",
        answer: WRITING,
    },
];

/// A served router on the socket with the defaults of new zones and a primary zone `held-zone`,
/// whose write path the test holds, with what the test reads of its state.
struct Served {
    _dir: tempfile::TempDir,
    _writer: crate::testing::LogHold,
    router: Router,
    manager: Arc<config::ConfigManager>,
    bodies: Arc<crate::guard::Budgets>,
    writing: Arc<tokio::sync::Semaphore>,
    hold: Arc<Hold>,
}

fn served() -> Served {
    let hold = Arc::new(Hold::default());
    let (dir, mut state, manager, _token, writer) =
        crate::testing::served_holding(Role::Operator, Arc::clone(&hold));
    // The clock is paused, and tokio moves it to the next timer while a read of the accounts runs
    // on a thread of its own, so the reads run on the thread of the request.
    state.auth_reads = Arc::new(crate::auth::Reads::inline());
    let file = |path: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.into(),
    };
    let server = manager.roots().config.path.join("server.toml");
    let text = std::fs::read_to_string(server).unwrap_or_default();
    let setup = config::Payload::Batch(vec![
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("server.toml"),
            content: format!(
                "{text}\n[zones]\nname_server = \"ns1.example.net\"\nserial = \"increment\"\n"
            ),
        },
        file(
            "zones/held-zone/zone.toml",
            "name = \"held.test\"\nkind = \"primary\"\n",
        ),
        file(
            "zones/held-zone/records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
    ]);
    let command = config::Command {
        id: config::CommandId::new("setup").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: setup,
    };
    manager.submit(command, UnixSeconds::new(200)).unwrap();
    Served {
        _dir: dir,
        _writer: writer,
        bodies: Arc::clone(&state.bodies),
        writing: Arc::clone(&state.writing),
        router: crate::testing::router(state, crate::Door::Socket),
        manager,
        hold,
    }
}

/// The bytes of the protected budget that the bodies in flight hold.
fn charged(bodies: &crate::guard::Budgets) -> usize {
    PROTECTED_BUDGET - bodies.left().1
}

/// The request of `case`, with the token of the test server.
fn request(case: &Case) -> Request<Body> {
    let mut request = Request::builder()
        .method(case.method)
        .uri(case.path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in case.headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(case.body)).unwrap()
}

/// `case`, sent while a change of the test holds the lock of the applier: it answers `answer` at
/// its deadline, its bytes stay taken after that answer, and they come back once the held change
/// lands and the task of the request ends.
async fn keeps_its_charge_past_its_answer(case: &Case) {
    let name = format!("{} {} {}", case.method, case.path, case.body);
    let served = served();
    let _release = Release(Arc::clone(&served.hold));
    let entered = served.hold.entered.load(SeqCst);
    served.hold.held.store(true, SeqCst);
    let held = {
        let manager = Arc::clone(&served.manager);
        tokio::task::spawn_blocking(move || {
            let note = config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/held-zone/zone.toml"),
                content: String::from("# held\nname = \"held.test\"\nkind = \"primary\"\n"),
            };
            let command = config::Command {
                id: config::CommandId::new("held").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: note,
            };
            manager.submit(command, UnixSeconds::new(210))
        })
    };
    until(&name, || served.hold.entered.load(SeqCst) == entered + 1).await;
    assert_eq!(charged(&served.bodies), 0, "{name}: nothing is charged yet");
    let sent = {
        let router = served.router.clone();
        let request = request(case);
        tokio::spawn(async move { crate::zones::tests::call(&router, request).await })
    };
    // The request read its body and waits for the lock with a place of the write path.
    until(&name, || {
        served.writing.available_permits() == crate::WRITING_AT_ONCE - 1
    })
    .await;
    let before = charged(&served.bodies);
    assert!(before > 0, "{name}: the body is charged");

    tokio::time::advance(crate::WRITE_TIMEOUT).await;
    until(&name, || sent.is_finished()).await;
    let (status, _, body) = sent.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}: {body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["type"], case.answer, "{name}: {body}");
    assert_eq!(
        charged(&served.bodies),
        before,
        "{name}: the task that holds the body keeps its charge past the answer"
    );

    served.hold.held.store(false, SeqCst);
    until(&name, || held.is_finished()).await;
    held.await.unwrap().unwrap();
    until(&name, || {
        served.writing.available_permits() == crate::WRITING_AT_ONCE && charged(&served.bodies) == 0
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_settings_write_keeps_its_charge_past_its_answer() {
    for case in SETTINGS {
        keeps_its_charge_past_its_answer(case).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_check_keeps_its_charge_past_its_answer() {
    for case in CHECKS {
        keeps_its_charge_past_its_answer(case).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_of_a_zone_keeps_its_charge_past_its_answer() {
    for case in ZONES {
        keeps_its_charge_past_its_answer(case).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_of_records_keeps_its_charge_past_its_answer() {
    for case in RECORDS {
        keeps_its_charge_past_its_answer(case).await;
    }
}

/// `case` with its blocking task of `stage` stalled inside the task: the handler answers
/// `out-of-time` at its deadline, the bytes stay taken after that answer, and they come back once
/// the stall lets the task end.
async fn a_stalled_task_keeps_its_charge(case: &Case, stage: crate::zone_records::Stage) {
    let name = format!("{} {} stalled at {stage:?}", case.method, case.path);
    let served = served();
    let (started, heard) = std::sync::mpsc::channel();
    let (release, waits) = std::sync::mpsc::channel();
    let stall = crate::zone_records::Stall {
        started,
        release: waits,
    };
    crate::zone_records::STALL.with(|cell| cell.set(Some((stage, stall))));
    let sent = {
        let router = served.router.clone();
        let request = request(case);
        tokio::spawn(async move { crate::zones::tests::call(&router, request).await })
    };
    until(&name, || heard.try_recv().is_ok()).await;
    let before = charged(&served.bodies);
    assert!(before > 0, "{name}: the body is charged");

    tokio::time::advance(crate::WRITE_TIMEOUT).await;
    until(&name, || sent.is_finished()).await;
    let (status, _, body) = sent.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}: {body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["type"], "/problems/out-of-time", "{name}: {body}");
    assert_eq!(
        charged(&served.bodies),
        before,
        "{name}: the stalled task keeps its charge past the answer"
    );

    release.send(()).unwrap();
    until(&name, || charged(&served.bodies) == 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_read_or_lookup_of_records_keeps_its_charge() {
    use crate::zone_records::Stage;
    let (change, merge) = (&RECORDS[0], &RECORDS[1]);
    for (case, stage) in [
        (change, Stage::Read),
        (change, Stage::Lookup),
        (merge, Stage::Read),
        (merge, Stage::Lookup),
        (merge, Stage::Parse),
    ] {
        a_stalled_task_keeps_its_charge(case, stage).await;
    }
}

/// The bytes of the open budget that the bodies in flight hold.
fn charged_open(bodies: &crate::guard::Budgets) -> usize {
    crate::guard::OPEN_BUDGET - bodies.left().0
}

/// `request` on `router`, with the next task of a write of the accounts or the tokens stalled
/// inside the task: the timeout of the request answers `503` while the task runs on, the bytes of
/// the body stay taken after that answer, and they come back once the stall lets the task end.
/// `charged` reads the budget of the route.
async fn a_held_write_of_the_accounts_keeps_its_charge(
    name: &str,
    router: &Router,
    request: Request<Body>,
    charged: impl Fn() -> usize,
) {
    a_held_task_keeps_its_charge(name, router, request, 0, charged).await;
}

/// The next task of the accounts on this thread waits. It gives the end that says when the task started, and
/// the end that lets it go.
fn hold_the_next() -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (started, heard) = std::sync::mpsc::channel();
    let (release, waits) = std::sync::mpsc::channel();
    let stall = crate::zone_records::Stall {
        started,
        release: waits,
    };
    super::HELD_STALL.with(|cell| cell.set(Some(stall)));
    (heard, release)
}

/// The same for a request with more than one task: the first `before_it` tasks run, and the one after them
/// is held.
async fn a_held_task_keeps_its_charge(
    name: &str,
    router: &Router,
    request: Request<Body>,
    before_it: usize,
    charged: impl Fn() -> usize,
) {
    let (mut heard, mut release) = hold_the_next();
    let sent = {
        let router = router.clone();
        tokio::spawn(async move { crate::zones::tests::call(&router, request).await })
    };
    until(name, || heard.try_recv().is_ok()).await;
    for _ in 0..before_it {
        // The next one is held before this one goes on.
        let (next_heard, next_release) = hold_the_next();
        release.send(()).unwrap();
        (heard, release) = (next_heard, next_release);
        until(name, || heard.try_recv().is_ok()).await;
    }
    let before = charged();
    assert!(before > 0, "{name}: the body is charged");

    tokio::time::advance(crate::REQUEST_TIMEOUT).await;
    until(name, || sent.is_finished()).await;
    let (status, _, body) = sent.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}: {body}");
    assert_eq!(
        charged(),
        before,
        "{name}: the task that holds the body keeps its charge past the answer"
    );

    release.send(()).unwrap();
    until_ended(name, || charged() == 0).await;
}

/// An admin's request of `method` on `path` with the JSON `body`.
fn admin(method: &str, path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header(JSON.0, JSON.1)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// The writes of an account, a password and a token, whose tasks copy fields of the body. Break:
/// pass no charge to the task of one of the four, or to one of the two tasks of a change with a proof, the check of
/// it and the write.
#[tokio::test(start_paused = true)]
async fn a_write_of_the_accounts_keeps_its_charge_past_its_answer() {
    let (_dir, mut state, _manager, _token) = crate::testing::served_as(Role::Admin);
    state.auth_reads = Arc::new(crate::auth::Reads::inline());
    let keeper = state.auth.account_named("keeper").unwrap().unwrap().id;
    let (bodies, auth) = (Arc::clone(&state.bodies), Arc::clone(&state.auth));
    let router = crate::testing::router(state, crate::Door::Socket);
    let password = r#"{"password": "another long passphrase", "proof": {"password": "a long enough passphrase"}}"#;
    let first = r#"{"name": "held", "role": "viewer", "password": "another long passphrase", "proof": {"password": "a long enough passphrase"}}"#;
    for (method, path, body, before_it) in [
        (
            "POST",
            String::from("/api/accounts"),
            r#"{"name": "held", "role": "viewer"}"#,
            0,
        ),
        (
            "PATCH",
            format!("/api/accounts/{keeper}"),
            r#"{"display": "Held"}"#,
            0,
        ),
        (
            "PUT",
            format!("/api/accounts/{keeper}/password"),
            password,
            0,
        ),
        (
            "PUT",
            format!("/api/accounts/{keeper}/password"),
            password,
            1,
        ),
        ("POST", String::from("/api/accounts"), first, 0),
        ("POST", String::from("/api/accounts"), first, 1),
        (
            "POST",
            String::from("/api/tokens"),
            r#"{"label": "held", "proof": {"password": "a long enough passphrase"}}"#,
            0,
        ),
        (
            "POST",
            String::from("/api/tokens"),
            r#"{"label": "held", "proof": {"password": "a long enough passphrase"}}"#,
            1,
        ),
    ] {
        let name = format!("{method} {path}, task {before_it}");
        let request = if body.contains("proof") {
            super::tests::person(&auth)
                .method(method)
                .uri(&path)
                .header(JSON.0, JSON.1)
                .body(Body::from(body))
                .unwrap()
        } else {
            admin(method, &path, body)
        };
        a_held_task_keeps_its_charge(&name, &router, request, before_it, || charged(&bodies)).await;
    }
}

/// A password that is still being hashed or checked when its request times out keeps its place at the
/// hash, so requests that nobody waits for run no more hashes at once than the server allows. Break: hold the
/// permit in the handler and not in the task, of a new password or of the proof of a new token.
#[tokio::test(start_paused = true)]
async fn a_hash_keeps_its_place_past_its_answer() {
    let (_dir, mut state, _manager, _token) = crate::testing::served_as(Role::Admin);
    state.auth_reads = Arc::new(crate::auth::Reads::inline());
    let keeper = state.auth.account_named("keeper").unwrap().unwrap().id;
    let (hashing, auth) = (Arc::clone(&state.hashing), Arc::clone(&state.auth));
    let places = hashing.available_permits();
    let router = crate::testing::router(state, crate::Door::Socket);
    let proof = super::tests::person(&auth)
        .method("POST")
        .uri("/api/tokens")
        .header(JSON.0, JSON.1)
        .body(Body::from(
            r#"{"label": "held", "proof": {"password": "a long enough passphrase"}}"#,
        ))
        .unwrap();
    let changed = |method: &str, path: &str, body: &'static str| {
        super::tests::person(&auth)
            .method(method)
            .uri(path)
            .header(JSON.0, JSON.1)
            .body(Body::from(body))
            .unwrap()
    };
    let password = changed(
        "PUT",
        &format!("/api/accounts/{keeper}/password"),
        r#"{"password": "another long passphrase", "proof": {"password": "a long enough passphrase"}}"#,
    );
    let first = changed(
        "POST",
        "/api/accounts",
        r#"{"name": "held", "role": "viewer", "password": "another long passphrase", "proof": {"password": "a long enough passphrase"}}"#,
    );
    // The check of the proof comes before the new hash.
    for (name, request, before_it) in [
        ("the proof", proof, 0),
        ("a new password", password, 1),
        ("a first password", first, 1),
    ] {
        a_held_task_keeps_its_charge(name, &router, request, before_it, || {
            places - hashing.available_permits()
        })
        .await;
    }
}

/// The setup of the first administrator, whose task copies its name and its password. The route is
/// open, so it charges the open budget. Break: pass no charge to its task.
#[tokio::test(start_paused = true)]
async fn the_setup_keeps_its_charge_past_its_answer() {
    let (_dir, mut state, _manager, token) = crate::testing::fresh();
    state.auth_reads = Arc::new(crate::auth::Reads::inline());
    let bodies = Arc::clone(&state.bodies);
    let router = crate::testing::router(state, crate::Door::Socket);
    let body = serde_json::json!({
        "token": token.expose(),
        "user": "first",
        "password": "a long enough passphrase",
    });
    let request = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header(JSON.0, JSON.1)
        .body(Body::from(body.to_string()))
        .unwrap();
    a_held_write_of_the_accounts_keeps_its_charge("POST /api/setup", &router, request, || {
        charged_open(&bodies)
    })
    .await;
}

/// The read of the setup token holds the token of the body, and it can run past the budget of the
/// reads: the request answers `accounts-busy`, the read keeps the charge after that answer, and
/// gives it back when it ends. Break: capture no charge in the read.
#[tokio::test]
async fn the_read_of_the_setup_token_keeps_its_charge_past_accounts_busy() {
    let (_dir, mut state, _manager, token) = crate::testing::fresh();
    let budget = std::time::Duration::from_millis(300);
    state.auth_reads = Arc::new(crate::auth::Reads::new(crate::auth::Reads::AT_ONCE, budget));
    let (arrived, go) = state
        .auth_reads
        .stop_at(state.auth_reads.started.load(SeqCst) + 1);
    let bodies = Arc::clone(&state.bodies);
    let router = crate::testing::router(state, crate::Door::Socket);
    let body = serde_json::json!({
        "token": token.expose(),
        "user": "first",
        "password": "a long enough passphrase",
    })
    .to_string();
    let request = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header(JSON.0, JSON.1)
        .body(Body::from(body.clone()))
        .unwrap();
    let sent = {
        let router = router.clone();
        tokio::spawn(async move { crate::zones::tests::call(&router, request).await })
    };
    let deadline = std::time::Duration::from_secs(10);
    tokio::task::spawn_blocking(move || arrived.recv_timeout(deadline))
        .await
        .unwrap()
        .expect("the read of the token reached its gate");
    let (status, _, answer) = tokio::time::timeout(deadline, sent)
        .await
        .expect("the setup answered")
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let answered: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answered["type"], "/problems/accounts-busy", "{answer}");
    assert_eq!(
        charged_open(&bodies),
        body.len(),
        "the read that holds the token keeps the charge of the body past the answer"
    );

    go.send(()).unwrap();
    until_ended("the read of the setup token", || charged_open(&bodies) == 0).await;
}
