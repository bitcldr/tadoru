//! The routes of the secrets over the socket of the API, with the real secret task behind the task
//! of this module: each answer of the task, the list, a change held past the wait of its route, a
//! client that goes away, the stop with a change held, and no value in any answer or line of the
//! log at `trace`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use api::node_secrets::SecretControl;
use http_body_util::BodyExt as _;
use tadoru_core::{Refusal, Reload, ReloadFailure, Secret, UnixSeconds};

use super::super::files::Step;
use super::super::files::hooks::When;
use super::super::tests::{Running, on_disk, started, started_proxied};
use super::*;

mod shared;

const MARKER: &str = "MARKER-r0u7";
/// The bound of every wait of these tests. None of them passes by waiting it out.
const DEADLINE: Duration = Duration::from_secs(10);
/// The wait of a route that a test lets pass. A change must reach the writer within it, also on a
/// slow disk, or it does not start.
const SHORT: Duration = Duration::from_secs(2);
/// A token of the admin that [`admin_state`] makes.
const TOKEN: &str = "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/api/node/secrets/tls_pkcs12_password";

/// The state of an API whose one account is an admin that holds [`TOKEN`], with `control` behind
/// the routes of the secrets, and the identifier of the account.
fn admin_state(dir: &Path, control: SecretControl) -> (api::ApiState, String) {
    let decided = |name: &str| config::Decided {
        path: dir.join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(settings::Live::starting());
    let manager = Arc::new(
        config::ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let auth = state::testing::auth_store(&roots.state.path).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    let account = auth
        .create_account(
            "tester",
            tadoru_core::Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    let presented = tadoru_core::Presented::parse(TOKEN).unwrap();
    let token = state::Token {
        id: presented.id,
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    auth.put_token(
        &token,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
    let state = api::ApiState {
        config: manager,
        live,
        auth: Arc::new(auth),
        seal_key: None,
        attempts: Arc::default(),
        auth_reads: Arc::default(),
        waits: api::Waits::SERVER,
        writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
        checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
        looking: Arc::new(tokio::sync::Semaphore::new(api::LOOKING_AT_ONCE)),
        signing_reads: Arc::new(tokio::sync::Semaphore::new(api::SIGNING_READS_AT_ONCE)),
        hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
        comparing: api::difference::places(),
        narrowing: api::difference::places(),
        scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
        bodies: Arc::default(),
        queries: None,
        blocking: None,
        switch: Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On)),
        cache: None,
        upstreams: None,
        search: None,
        dns_client: None,
        signatures: None,
        clock: None,
        zone_clock: None,
        expiry: None,
        signing: None,
        signing_looks: None,
        lifted: Arc::default(),
        anchors: None,
        debug_report: None,
        certificates: None,
        discovery: None,
        secrets: None,
        tsig_keys: None,
        sign_in: None,
        listener_devices: None,
        node_secrets: Some(control),
        transfer_identity: None,
        tsig_control: None,
        stubs_in_force: api::Published::default(),
        stub_refresh: None,
        secondary_refresh: None,
        anames: api::Published::default(),
        info: None,
        serving: None,
        logs: None,
    };
    (state, account.id)
}

/// A secret task over its own directory, the task of this module in front of it, and the API on a
/// socket, whose route waits `wait` for an answer.
struct Rig {
    root: tempfile::TempDir,
    _api: tempfile::TempDir,
    running: Running,
    forwarder: Forwarder,
    socket: PathBuf,
    actor: String,
    config: Arc<config::ConfigManager>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    /// The budgets of the bodies of the served state, which a held write keeps charged.
    bodies: Arc<api::guard::Budgets>,
}

async fn rig(wait: Duration) -> Rig {
    let root = tempfile::tempdir().unwrap();
    let running = started(root.path());
    rig_over(root, running, wait).await
}

/// The rig over the task of `running`, whose directory is `root`.
async fn rig_over(root: tempfile::TempDir, running: Running, wait: Duration) -> Rig {
    let (control, asks) = SecretControl::channel();
    let forwarder = spawn(
        &tokio::runtime::Handle::current(),
        running.secrets.clone(),
        asks,
    );
    let api = tempfile::tempdir().unwrap();
    let (state, actor) = admin_state(api.path(), control.with_wait(wait));
    let bodies = Arc::clone(&state.bodies);
    let config = Arc::clone(&state.config);
    let runtime_dir = api.path().join("run");
    let socket = runtime_dir.join(api::SOCKET);
    let serving = tokio::spawn(async move { api::serve(&runtime_dir, state).await });
    tokio::time::timeout(DEADLINE, async {
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the socket is served");
    Rig {
        root,
        _api: api,
        running,
        forwarder,
        socket,
        actor,
        config,
        serving,
        bodies,
    }
}

impl Rig {
    /// One request over a new connection of the socket, with the admin token: the status and the
    /// body.
    async fn send(&self, method: &str, path: &str, body: Option<String>) -> (u16, String) {
        sent(&self.socket, method, path, body).await
    }

    async fn put(&self, value: &str) -> (u16, String) {
        let body = serde_json::json!({ "value": value }).to_string();
        self.send("PUT", PATH, Some(body)).await
    }

    async fn delete(&self) -> (u16, String) {
        self.send("DELETE", PATH, None).await
    }

    async fn list(&self) -> serde_json::Value {
        let (status, body) = self.send("GET", "/api/node/secrets", None).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["secrets"][0].clone()
    }

    /// The stop of the start: the task of the routes, then the secret task.
    async fn stop(self) {
        tokio::time::timeout(DEADLINE, async {
            self.forwarder.stop().await;
            self.running.stopper.stop().await;
        })
        .await
        .expect("the stop ended");
        self.serving.abort();
    }
}

async fn sent(socket: &Path, method: &str, path: &str, body: Option<String>) -> (u16, String) {
    tokio::time::timeout(DEADLINE, async {
        let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("authorization", format!("Bearer {TOKEN}"));
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(http_body_util::Full::new(hyper::body::Bytes::from(
                body.unwrap_or_default(),
            )))
            .unwrap();
        let answer = sender.send_request(request).await.unwrap();
        let status = answer.status().as_u16();
        let bytes = answer.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    })
    .await
    .expect("an answer within the deadline")
}

fn kind(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A capture of the log at `trace`, every target, in the text form or the JSON form, for `run` on a
/// runtime of one thread. The dispatcher goes to each blocking thread, and spawned tasks run on the
/// thread of the capture. A second dispatcher is registered first, so a callsite that another test
/// met first is not read as never wanted. Three control lines, from the thread, a
/// spawned task and a blocking thread, must be in the capture. `run` gets the capture, so a test
/// can wait for a line of the server.
pub(super) fn traced<F: std::future::Future<Output = ()>>(
    json: bool,
    run: impl FnOnce(Kept) -> F,
) -> String {
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let sink = kept.clone();
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone());
    let dispatch = match json {
        true => tracing::Dispatch::new(builder.json().finish()),
        false => tracing::Dispatch::new(builder.finish()),
    };
    tracing::dispatcher::with_default(&dispatch, || {
        let inherited = dispatch.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .on_thread_start(move || {
                std::mem::forget(tracing::dispatcher::set_default(&inherited));
            })
            .build()
            .unwrap();
        runtime.block_on(async {
            tracing::trace!(control = "thread", "a control line");
            tokio::spawn(async { tracing::trace!(control = "task", "a control line") })
                .await
                .unwrap();
            tokio::task::spawn_blocking(|| tracing::trace!(control = "blocking", "a control line"))
                .await
                .unwrap();
            run(kept.clone()).await;
        });
    });
    let text = kept.text();
    for control in ["thread", "task", "blocking"] {
        assert!(
            text.contains(control),
            "the capture lost the control line of {control}"
        );
    }
    text
}

/// What a capture of the log kept.
#[derive(Clone, Default)]
pub(super) struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

impl Kept {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The lines of the log that name `actor`, which are the lines of the changes.
fn changes_of<'a>(text: &'a str, actor: &str) -> Vec<&'a str> {
    text.lines().filter(|line| line.contains(actor)).collect()
}

/// A write, the list, a clear, and a clear of a secret that is not set, through the routes to the
/// file: each change is one line with the actor and its result. Break: answer the list from the
/// state before the change.
#[test]
fn a_write_and_a_clear_reach_the_file_and_the_list() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(DEADLINE).await;
        *kept = rig.actor.clone();
        let entry = rig.list().await;
        assert_eq!(
            (entry["set"].clone(), entry["readable"].clone()),
            (false.into(), true.into())
        );
        assert_eq!(
            rig.put("pass").await,
            (200, String::from(r#"{"reload":"none"}"#))
        );
        assert_eq!(on_disk(rig.root.path()).as_deref(), Some(&b"pass"[..]));
        let entry = rig.list().await;
        assert_eq!(entry["set"], true);
        assert!(
            entry["changed_at"].as_i64().is_some_and(|at| at > 0),
            "{entry}"
        );
        assert_eq!(
            rig.delete().await,
            (200, String::from(r#"{"reload":"none"}"#))
        );
        assert_eq!(on_disk(rig.root.path()), None);
        assert_eq!(rig.list().await["set"], false);
        assert_eq!(
            rig.delete().await,
            (200, String::from(r#"{"reload":"none"}"#))
        );
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 3, "{text}");
    assert!(
        lines[0].contains("change=\"write\"") || lines[0].contains("change=write"),
        "{}",
        lines[0]
    );
    assert!(
        lines
            .iter()
            .all(|line| line.contains("in place") && line.contains("reload"))
    );
}

/// Each reload of the hook reaches the answer as it is: the four values and both reasons. Break:
/// map every reload to `none`.
#[tokio::test]
async fn each_reload_reaches_the_answer() {
    let rig = rig(DEADLINE).await;
    for (reload, said) in [
        (Reload::Served, r#"{"reload":"served"}"#),
        (
            Reload::Failed(ReloadFailure::DoesNotOpen),
            r#"{"reload":"failed","reason":"does_not_open"}"#,
        ),
        (
            Reload::Failed(ReloadFailure::Moved),
            r#"{"reload":"failed","reason":"moved"}"#,
        ),
        (Reload::NextRequest, r#"{"reload":"next_request"}"#),
        (Reload::None, r#"{"reload":"none"}"#),
    ] {
        *rig.running.script.reload.lock().unwrap() = Some(reload);
        assert_eq!(rig.put("pass").await, (200, String::from(said)));
    }
    rig.stop().await;
}

/// Each fault of the task has its answer: a refusal, a failure before the rename, a failed sync
/// after it, a rename whose look fails, and a stop. Break: map `Unknown` to `Unwritten`.
#[tokio::test]
async fn each_fault_of_the_task_has_its_answer() {
    let rig = rig(DEADLINE).await;
    *rig.running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
    let (status, body) = rig.put("pass").await;
    assert_eq!(
        (status, kind(&body)),
        (422, String::from("/problems/secret-refused"))
    );
    assert_eq!(on_disk(rig.root.path()), None);
    *rig.running.script.refuse.lock().unwrap() = None;

    let faults = &rig.running.files.faults;
    faults.fail(Step::Write, When::Before);
    let (status, body) = rig.put("pass").await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/secret-unwritten"))
    );
    assert_eq!(on_disk(rig.root.path()), None);

    faults.clear();
    faults.fail(Step::SyncRoot, When::Before);
    let (status, body) = rig.put("pass").await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/secret-uncertain"))
    );
    assert!(body.contains("in place"), "{body}");
    assert_eq!(on_disk(rig.root.path()).as_deref(), Some(&b"pass"[..]));

    faults.clear();
    faults.fail(Step::Rename, When::After);
    faults.fail(Step::Look, When::Before);
    let (status, body) = rig.put("other").await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/secret-uncertain"))
    );
    assert!(body.contains("does not know"), "{body}");
    let entry = rig.list().await;
    assert_eq!(
        (entry["readable"].clone(), entry["reason"].clone()),
        (false.into(), "unsettled".into())
    );
    faults.clear();

    // The secret task stops first, so the change that comes after it is refused.
    let Rig {
        running,
        forwarder,
        socket,
        serving,
        root: _root,
        _api,
        ..
    } = rig;
    running.stopper.stop().await;
    let body = serde_json::json!({ "value": "late" }).to_string();
    let (status, body) = sent(&socket, "PUT", PATH, Some(body)).await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/secret-unwritten"))
    );
    tokio::time::timeout(DEADLINE, forwarder.stop())
        .await
        .unwrap();
    serving.abort();
}

/// A list answers while a write is held in the secret task, with the state before it. Break:
/// answer a list from the task that runs the changes.
#[tokio::test]
async fn a_list_answers_while_a_write_is_held() {
    let rig = Arc::new(rig(DEADLINE).await);
    let (reached, release) = rig.running.files.faults.hold(Step::Write);
    let writing = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.put("held").await }
    });
    tokio::time::timeout(DEADLINE, reached)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rig.list().await["set"], false);
    release.send(()).unwrap();
    let (status, body) = tokio::time::timeout(DEADLINE, writing)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(rig.list().await["set"], true);
    Arc::into_inner(rig).unwrap().stop().await;
}

/// A write held past the wait of its route, after its commit: the route answers 503 `secret-uncertain`, a second
/// change is 429 while the first runs, and once it is let go, the value is on the disk and in the
/// list, its one line names the actor, and the permit is free. Then the same with the request of
/// the client dropped. The body stays charged while the write is held after the
/// `503`, and the budget is whole once the write ends. Break: drop the
/// permit when the route gives up, or drop `keep` before the work of the secret task.
#[test]
fn a_write_past_the_wait_finishes_logs_and_frees_its_permit() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = Arc::new(rig(SHORT).await);
        *kept = rig.actor.clone();
        let (reached, release) = rig.running.files.faults.hold(Step::SyncNode);
        let writing = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.put("first").await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        let (status, body) = tokio::time::timeout(DEADLINE, writing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (status, kind(&body)),
            (503, String::from("/problems/secret-uncertain"))
        );
        assert!(body.contains("the wait passed"), "{body}");
        let sent = serde_json::json!({ "value": "first" }).to_string();
        assert_eq!(
            rig.bodies.protected_in_flight(),
            sent.len(),
            "the held write keeps the charge of its body past the 503"
        );
        assert_eq!(rig.put("second").await.0, 429);
        release.send(()).unwrap();
        // The permit is free once the change is answered and logged.
        let freed = tokio::time::timeout(DEADLINE, async {
            loop {
                match rig.delete().await.0 {
                    429 => tokio::time::sleep(Duration::from_millis(20)).await,
                    status => break status,
                }
            }
        })
        .await
        .expect("the permit came free");
        assert_eq!(freed, 200);
        let whole = tokio::time::timeout(DEADLINE, async {
            while rig.bodies.protected_in_flight() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(whole.is_ok(), "the budget is whole once the write ended");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    let lines = changes_of(&text, &actor);
    // The first write and the clear. The refused second change reached no task.
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines.iter().all(|line| line.contains("in place")), "{text}");
}

/// One `PUT` of `value` on a connection that this future owns whole: the connection ends with it,
/// so a test that drops the future closes the connection of the client.
async fn put_owning_its_connection(socket: &Path, value: &str) -> u16 {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    let request = hyper::Request::builder()
        .method("PUT")
        .uri(PATH)
        .header("host", "localhost")
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(hyper::body::Bytes::from(
            serde_json::json!({ "value": value }).to_string(),
        )))
        .unwrap();
    tokio::select! {
        answer = sender.send_request(request) => answer.unwrap().status().as_u16(),
        ended = connection => panic!("the connection ended before the answer: {ended:?}"),
    }
}

/// A client that closes its connection while its write is held, inside the wait of its route.
/// The write is let go only after the server saw it: the task that waits for the end of the change
/// logs that nobody takes its answer, which is the handler gone with its connection. That is a handshake
/// with the server, so the order is fixed. The change still finishes, is logged with its actor,
/// and frees its permit. Break: drop the change when the reply
/// closes.
#[test]
fn a_client_that_closes_its_connection_does_not_stop_its_change() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |log| async move {
        let rig = rig(DEADLINE).await;
        *kept = rig.actor.clone();
        let (reached, release) = rig.running.files.faults.hold(Step::Write);
        let client = tokio::spawn({
            let socket = rig.socket.clone();
            async move { put_owning_its_connection(&socket, "dropped").await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        client.abort();
        // The handshake: the task of the client, and its connection, are gone.
        assert!(
            tokio::time::timeout(DEADLINE, client)
                .await
                .unwrap()
                .is_err()
        );
        // The server side: the handler is gone, and its reply with it.
        tokio::time::timeout(DEADLINE, async {
            while !log.text().contains("went away, and the act goes on") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the server saw the caller go away");
        release.send(()).unwrap();
        let freed = tokio::time::timeout(DEADLINE, async {
            loop {
                match rig.delete().await.0 {
                    429 => tokio::time::sleep(Duration::from_millis(20)).await,
                    status => break status,
                }
            }
        })
        .await
        .expect("the permit came free");
        assert_eq!(freed, 200);
        assert_eq!(on_disk(rig.root.path()), None);
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    // The dropped write, then the clear.
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0].contains("write") && lines[0].contains("in place"),
        "{text}"
    );
    assert!(lines[1].contains("clear"), "{text}");
}

/// The task of the routes stopped while the API still serves, as in the stop of the start: a
/// write and a clear are 503 `secret-unwritten`, the disk keeps the value of before, no line names
/// the actor, and the permit goes back, so the second change is refused the same way and not as
/// busy. Break: answer an ask that was not sent as uncertain.
#[test]
fn after_the_stop_of_the_routes_a_change_keeps_the_value_of_before() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(DEADLINE).await;
        *kept = rig.actor.clone();
        assert_eq!(rig.put("before").await.0, 200);
        let Rig {
            root,
            _api,
            running,
            forwarder,
            socket,
            serving,
            ..
        } = rig;
        tokio::time::timeout(DEADLINE, forwarder.stop())
            .await
            .unwrap();
        let after = serde_json::json!({ "value": "after" }).to_string();
        for (method, body) in [("PUT", Some(after)), ("DELETE", None)] {
            let (status, body) = sent(&socket, method, PATH, body).await;
            assert_eq!(
                (status, kind(&body)),
                (503, String::from("/problems/secret-unwritten")),
                "{method}"
            );
            assert!(body.contains("value of before stands"), "{body}");
        }
        assert_eq!(on_disk(root.path()).as_deref(), Some(&b"before"[..]));
        tokio::time::timeout(DEADLINE, running.stopper.stop())
            .await
            .unwrap();
        serving.abort();
    });
    // The write before the stop alone.
    assert_eq!(changes_of(&text, &actor).len(), 1, "{text}");
}

/// A write and a clear that the secret task takes and whose reply goes with no answer, as where
/// its work panics or is cancelled after it took the ask: each is 503 `secret-uncertain`, claims
/// neither that the value of before stands nor that the name reads as unsettled, and its line
/// says that the change is not certain. Break: map `Lost` to `Stopping`.
#[test]
fn a_change_whose_reply_is_lost_is_uncertain() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let (secrets, reader) = super::super::tests::dropping();
        let (control, asks) = SecretControl::channel();
        let forwarder = spawn(&tokio::runtime::Handle::current(), secrets, asks);
        let api = tempfile::tempdir().unwrap();
        let (state, account) = admin_state(api.path(), control.with_wait(DEADLINE));
        *kept = account;
        let runtime_dir = api.path().join("run");
        let socket = runtime_dir.join(api::SOCKET);
        let serving = tokio::spawn(async move { api::serve(&runtime_dir, state).await });
        tokio::time::timeout(DEADLINE, async {
            while !socket.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the socket is served");
        let value = serde_json::json!({ "value": "lost" }).to_string();
        for (method, body) in [("PUT", Some(value)), ("DELETE", None)] {
            let (status, body) = sent(&socket, method, PATH, body).await;
            assert_eq!(
                (status, kind(&body)),
                (503, String::from("/problems/secret-uncertain")),
                "{method}: {body}"
            );
            assert!(body.contains("ended before it answered"), "{body}");
            assert!(!body.contains("stand"), "{body}");
            assert!(!body.contains("unsettled"), "{body}");
        }
        tokio::time::timeout(DEADLINE, forwarder.stop())
            .await
            .expect("the stop ended");
        reader.abort();
        serving.abort();
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(line.contains("is not certain"), "{text}");
        assert!(line.contains("result=\"lost\""), "{text}");
    }
}

/// The stop of this task with a write held whose client went away, a change and a list waiting in
/// the channel: the change that waits is answered `Stopping` with its line, the list from the book,
/// and the stop ends only once the held write is on the disk and logged. Break:
/// end the stop without joining the changes.
#[test]
fn the_stop_answers_what_waits_and_joins_a_held_change() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let root = tempfile::tempdir().unwrap();
        let running = started(root.path());
        let (asks, waiting) = mpsc::channel(4);
        let forwarder = spawn(
            &tokio::runtime::Handle::current(),
            running.secrets.clone(),
            waiting,
        );
        let permits = Arc::new(tokio::sync::Semaphore::new(4));
        let ask = |value: &str| {
            let (reply, answer) = oneshot::channel();
            let ask = SecretAsk::Change(ChangeAsk {
                secret: NodeSecret::TlsPkcs12Password.into(),
                change: SecretChange::Write(Secret::new(value)),
                actor: String::from("account-0042"),
                reply,
                permit: Arc::clone(&permits).try_acquire_owned().unwrap(),
                deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(20),
                keep: None,
            });
            (ask, answer)
        };
        *kept = String::from("account-0042");
        let (reached, release) = running.files.faults.hold(Step::Write);
        let (held, abandoned) = ask("held");
        asks.send(held).await.unwrap();
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        drop(abandoned);
        // Neither of these is read before the stop: the runtime has one thread, and nothing
        // yields between the sends and the stop.
        let (waiting_change, waiting_answer) = ask("waiting");
        asks.try_send(waiting_change).unwrap();
        let (list, listed) = oneshot::channel();
        asks.try_send(SecretAsk::List(list)).unwrap();
        let mut stopping = std::pin::pin!(forwarder.stop());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stopping.as_mut())
                .await
                .is_err(),
            "the stop ended with a change held"
        );
        assert_eq!(
            tokio::time::timeout(DEADLINE, waiting_answer)
                .await
                .unwrap()
                .unwrap(),
            Err(ChangeFailed::Stopping)
        );
        let listed = tokio::time::timeout(DEADLINE, listed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(listed[0].state, SecretState::Unset);
        release.send(()).unwrap();
        tokio::time::timeout(DEADLINE, stopping)
            .await
            .expect("the stop ended");
        assert_eq!(on_disk(root.path()).as_deref(), Some(&b"held"[..]));
        assert_eq!(permits.available_permits(), 4);
        tokio::time::timeout(DEADLINE, running.stopper.stop())
            .await
            .unwrap();
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines.iter().any(|line| line.contains("stopping")), "{text}");
    assert!(lines.iter().any(|line| line.contains("in place")), "{text}");
}

/// A value with the marker, through each answer of the task and each way a change ends, in no
/// answer, no list and no line of the log at `trace`, in either form, the lines of the blocking
/// threads too. Break: log the value in the line of a change.
#[test]
fn no_answer_and_no_line_holds_a_value() {
    for json in [false, true] {
        let mut answers = Vec::new();
        let kept = &mut answers;
        let text = traced(json, |_| async move {
            let rig = Arc::new(rig(SHORT).await);
            let value = format!("{MARKER}-value");
            kept.push(rig.put(&value).await);
            *rig.running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
            kept.push(rig.put(&value).await);
            *rig.running.script.refuse.lock().unwrap() = None;
            let faults = &rig.running.files.faults;
            for (step, when) in [
                (Step::Write, When::Before),
                (Step::SyncRoot, When::Before),
                (Step::Rename, When::After),
            ] {
                faults.clear();
                faults.fail(step, when);
                if step == Step::Rename {
                    faults.fail(Step::Look, When::Before);
                }
                kept.push(rig.put(&value).await);
            }
            faults.clear();
            let (reached, release) = faults.hold(Step::Write);
            let writing = tokio::spawn({
                let rig = Arc::clone(&rig);
                let value = value.clone();
                async move { rig.put(&value).await }
            });
            tokio::time::timeout(DEADLINE, reached)
                .await
                .unwrap()
                .unwrap();
            kept.push(
                tokio::time::timeout(DEADLINE, writing)
                    .await
                    .unwrap()
                    .unwrap(),
            );
            release.send(()).unwrap();
            let (status, body) = rig.send("GET", "/api/node/secrets", None).await;
            kept.push((status, body));
            tokio::time::timeout(DEADLINE, async {
                while on_disk(rig.root.path()).is_none() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            Arc::into_inner(rig).unwrap().stop().await;
        });
        assert!(!text.contains(MARKER), "{text}");
        assert_eq!(answers.len(), 7);
        if !json {
            // Each result of a failure has its message.
            let results: Vec<&str> = text
                .lines()
                .filter(|line| line.contains("result="))
                .collect();
            for (result, message) in [
                ("\"refused\"", "was not made"),
                ("\"unwritten\"", "was not made"),
                ("\"unknown\"", "is not certain"),
                ("\"uncertain\"", "a crash can still lose it"),
            ] {
                let lines: Vec<&&str> = results
                    .iter()
                    .filter(|line| line.contains(result))
                    .collect();
                assert!(!lines.is_empty(), "no line of {result}: {text}");
                assert!(
                    lines.iter().all(|line| line.contains(message)),
                    "{result}: {lines:?}"
                );
            }
        }
        for (status, body) in &answers {
            assert!(!body.contains(MARKER), "{status}: {body}");
        }
    }
}

/// The password of the proxy through the routes, with the real reader of the task and no script:
/// 422 `secret-refused` with the sentence of SOCKS5 and nothing written, then `next_request`, and
/// the list of both names in the order of the contract, written here by hand.
/// Break: answer the refusal of the kind with another token, or list the names in another order.
#[tokio::test]
async fn the_password_of_the_proxy_answers_through_the_routes() {
    let root = tempfile::tempdir().unwrap();
    let routes = crate::outbound_ways::testing::proxy_routes(tadoru_core::ProxyKind::Socks5, true);
    let running = started_proxied(root.path(), &routes);
    let rig = rig_over(root, running, DEADLINE).await;
    let path = "/api/node/secrets/outbound_proxy_password";
    let file = rig.root.path().join("secrets/node/outbound_proxy_password");

    let long = serde_json::json!({ "value": format!("{MARKER}{}", "a".repeat(255)) });
    let (status, body) = rig.send("PUT", path, Some(long.to_string())).await;
    assert_eq!(
        (status, kind(&body)),
        (422, String::from("/problems/secret-refused"))
    );
    let detail = serde_json::from_str::<serde_json::Value>(&body).unwrap()["detail"].clone();
    assert_eq!(
        detail,
        "the password is longer than SOCKS5 carries, which is 255 bytes, so nothing was written \
         and the value of before stays"
    );
    assert!(!body.contains(MARKER), "{body}");
    assert!(!file.exists());

    let good = serde_json::json!({ "value": "pass" }).to_string();
    assert_eq!(
        rig.send("PUT", path, Some(good)).await,
        (200, String::from(r#"{"reload":"next_request"}"#))
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"pass");

    let (status, body) = rig.send("GET", "/api/node/secrets", None).await;
    assert_eq!(status, 200, "{body}");
    let listed = serde_json::from_str::<serde_json::Value>(&body).unwrap()["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["name"].clone(), entry["set"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        vec![
            ("tls_pkcs12_password".into(), false.into()),
            ("outbound_proxy_password".into(), true.into()),
        ]
    );

    assert_eq!(
        rig.send("DELETE", path, None).await,
        (200, String::from(r#"{"reload":"next_request"}"#))
    );
    assert!(!file.exists());
    rig.stop().await;
}
