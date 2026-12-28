//! The routes of the TSIG keys over the socket of the API, with the real secret task behind the
//! task of this module: an add with a made and a given secret, the list, a remove, each answer of
//! the task, a change held past the wait of its route, the stop with a change held, and no secret
//! in any answer but the one 201 of a made secret, or in any line of the log at `trace`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::Revision;

use api::tsig_keys::TsigControl;
use base64::Engine as _;
use http_body_util::BodyExt as _;
use tadoru_core::{TsigAlgorithm, UnixSeconds};

use super::*;
use crate::secrets::files::hooks::When;
use crate::secrets::files::{Files, Step};

/// The bound of every wait of these tests, and the wait of each route. None of them passes by
/// waiting it out.
const DEADLINE: Duration = Duration::from_secs(10);
/// A token of the admin that [`admin_state`] makes.
const TOKEN: &str = "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/api/tsig-keys";
/// A secret that a request gives, which needs escapes in JSON.
const GIVEN: &str = "MARKER-8b \"quoted\" back\\slash of the peer";

/// The state of an API whose one account is an admin that holds [`TOKEN`], with `control` behind
/// the routes of the TSIG keys, and the identifier of the account.
fn admin_state(dir: &Path, control: TsigControl) -> (api::ApiState, String) {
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
        node_secrets: None,
        transfer_identity: None,
        tsig_control: Some(control),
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

/// A secret task over its own directory, what it serves of the keys, the task of this module in
/// front of it, and the API on a socket, whose route waits [`DEADLINE`] for an answer. Each
/// ordinary change ends well within it, and a test lets it pass with [`past_the_wait`] alone.
struct Rig {
    root: tempfile::TempDir,
    _api: tempfile::TempDir,
    files: Files,
    served: TsigServed,
    stopper: crate::secrets::Stopper,
    forwarder: Forwarder,
    socket: PathBuf,
    actor: String,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    /// The budgets of the bodies of the served state, which a held change keeps charged.
    bodies: Arc<api::guard::Budgets>,
    /// The revision in force of the API, which the task of this module reads after a remove.
    live: Arc<settings::Live>,
}

/// The API on a socket of its own, with `control` behind the routes of the TSIG keys.
struct Api {
    dir: tempfile::TempDir,
    socket: PathBuf,
    actor: String,
    live: Arc<settings::Live>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    bodies: Arc<api::guard::Budgets>,
}

async fn api_over(control: TsigControl) -> Api {
    let dir = tempfile::tempdir().unwrap();
    let (state, actor) = admin_state(dir.path(), control);
    let bodies = Arc::clone(&state.bodies);
    let live = Arc::clone(&state.live);
    let runtime_dir = dir.path().join("run");
    let socket = runtime_dir.join(api::SOCKET);
    let serving = tokio::spawn(async move { api::serve(&runtime_dir, state).await });
    tokio::time::timeout(DEADLINE, async {
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the socket is served");
    Api {
        dir,
        socket,
        actor,
        live,
        serving,
        bodies,
    }
}

async fn rig() -> Rig {
    rig_over(tempfile::tempdir().unwrap()).await
}

/// The rig over the state root `root`, whose key file the start reads as it finds it.
async fn rig_over(root: tempfile::TempDir) -> Rig {
    let files = Files::new(root.path().to_owned());
    let served = TsigServed::open(&files);
    let (secrets, stopper, _) = crate::secrets::spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        crate::secrets::SecretBook::unset(),
        (None, None),
        served.clone(),
    );
    let (control, asks) = TsigControl::channel();
    let Api {
        dir: api,
        socket,
        actor,
        live,
        serving,
        bodies,
    } = api_over(control.with_wait(DEADLINE)).await;
    let forwarder = spawn(
        &tokio::runtime::Handle::current(),
        secrets,
        served.clone(),
        Arc::clone(&live),
        asks,
    );
    Rig {
        root,
        _api: api,
        files,
        served,
        stopper,
        forwarder,
        socket,
        actor,
        serving,
        bodies,
        live,
    }
}

impl Rig {
    async fn send(&self, method: &str, path: &str, body: Option<String>) -> (u16, String) {
        sent(&self.socket, method, path, body).await
    }

    async fn add(&self, body: serde_json::Value) -> (u16, String) {
        self.send("POST", PATH, Some(body.to_string())).await
    }

    async fn remove(&self, name: &str) -> (u16, String) {
        self.send("DELETE", &format!("{PATH}/{name}"), None).await
    }

    async fn list(&self) -> serde_json::Value {
        let (status, body) = self.send("GET", PATH, None).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// The names that the key file holds, as the writer of the secrets reads it.
    fn on_disk(&self) -> Vec<String> {
        match self.files.tsig().read() {
            Held::Set(file) => file.iter().map(|key| key.name().to_string()).collect(),
            Held::Unset => Vec::new(),
            Held::Unreadable(fault) => panic!("the key file does not read: {fault}"),
        }
    }

    /// The stop of the start: the task of the routes, then the secret task.
    async fn stop(self) {
        tokio::time::timeout(DEADLINE, async {
            self.forwarder.stop().await;
            self.stopper.stop().await;
        })
        .await
        .expect("the stop ended");
        self.serving.abort();
    }
}

/// One request on its own connection. Its bound is past the wait of the route, so the route
/// answers first, also where [`past_the_wait`] moves the clock.
async fn sent(socket: &Path, method: &str, path: &str, body: Option<String>) -> (u16, String) {
    tokio::time::timeout(2 * DEADLINE, async {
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

/// Let the wait of a route pass while its change is held on the blocking thread of the secret
/// task: the clock stops, moves past the wait, and goes on. The held work keeps the stopped clock
/// from moving on its own, so only this moves it, and no ordinary change runs meanwhile.
async fn past_the_wait() {
    tokio::time::pause();
    tokio::time::advance(DEADLINE + Duration::from_millis(1)).await;
    tokio::time::resume();
}

fn kind(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A capture of the log at `trace`, every target, in the text form or the JSON form, for `run` on a
/// runtime of one thread, as the tests of the routes of the secrets of the node take it. The
/// dispatcher goes to each blocking thread, and spawned tasks run on the thread of the capture. A second dispatcher is registered first, so a callsite that another test
/// met first is not read as never wanted. Three control lines, from the thread, a
/// spawned task and a blocking thread, must be in the capture. `run` gets the capture, so a test
/// can wait for a line of the server.
fn traced<F: std::future::Future<Output = ()>>(json: bool, run: impl FnOnce(Kept) -> F) -> String {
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
struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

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

/// The lines of this module that name `actor`, which are the lines of the changes.
fn changes_of<'a>(text: &'a str, actor: &str) -> Vec<&'a str> {
    text.lines()
        .filter(|line| line.contains(actor) && line.contains(TARGET))
        .collect()
}

/// An add with a made secret, an add with a given one, the list, and a remove, through the routes
/// to the file: the 201 of the made secret alone holds it, it keys the served key, each change is
/// one line with the actor, and a remove of a key that is gone is 404 with its line. Break: answer
/// the list from the state before the change, or log `added` for a refusal.
#[test]
fn an_add_a_list_and_a_remove_reach_the_file() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig().await;
        *kept = rig.actor.clone();
        let (status, body) = rig
            .add(serde_json::json!({"name": "XFR.Example.com."}))
            .await;
        assert_eq!(status, 201, "{body}");
        let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["name"], "xfr.example.com");
        assert_eq!(answer["algorithm"], "hmac-sha256");
        assert_eq!(
            (answer["made"].clone(), answer["durable"].clone()),
            (true.into(), true.into())
        );
        let made = base64::engine::general_purpose::STANDARD
            .decode(answer["secret_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(made.len(), 32);
        assert_eq!(answer["secret_octets"], 32);
        // The answer holds the secret that serves.
        let keys = rig.served.keys();
        let served = keys.load();
        assert!(
            served
                .iter()
                .any(|key| key.name().to_string() == "xfr.example.com.")
        );

        let (status, body) = rig
            .add(serde_json::json!({"name": "old.example", "algorithm": "hmac-sha1", "secret_text": GIVEN}))
            .await;
        assert_eq!(status, 201, "{body}");
        assert!(!body.contains("secret_base64"), "{body}");
        assert!(!body.contains("MARKER"), "{body}");
        assert_eq!(rig.on_disk(), ["old.example.", "xfr.example.com."]);

        let list = rig.list().await;
        assert_eq!(list["fault"], serde_json::Value::Null);
        let names: Vec<&str> = list["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["old.example", "xfr.example.com"]);
        assert_eq!(list["keys"][0]["secret_octets"], GIVEN.len());
        assert_eq!(list["keys"][0]["made"], false);
        assert!(!list.to_string().contains("MARKER"));

        let (status, body) = rig
            .add(serde_json::json!({"name": "xfr.example.COM"}))
            .await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(kind(&body), "/problems/tsig-key-exists");
        let (status, body) = rig.remove("Old.Example.").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, r#"{"name":"old.example","removed":true}"#);
        let (status, body) = rig.remove("old.example").await;
        assert_eq!(
            (status, kind(&body)),
            (404, String::from("/problems/tsig-key-unknown"))
        );
        assert_eq!(rig.on_disk(), ["xfr.example.com."]);
        // The routes enter nothing in the replay book: it holds the MACs of signed requests alone.
        assert!(rig.served.replays().is_empty());
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 5, "{text}");
    assert!(
        lines[0].contains("added a TSIG key") && lines[0].contains("made=true"),
        "{text}"
    );
    assert!(lines[0].contains("key=xfr.example.com "), "{text}");
    assert!(
        lines[1].contains("added a TSIG key") && lines[1].contains("made=false"),
        "{text}"
    );
    assert!(
        lines[2].contains("was not made") && lines[2].contains("result=\"exists\""),
        "{text}"
    );
    assert!(lines[3].contains("removed a TSIG key"), "{text}");
    assert!(
        lines[4].contains("was not made") && lines[4].contains("result=\"not_held\""),
        "{text}"
    );
}

/// Each answer of the secret task that a test can bring about, with the status and the `type` of
/// the route, and what the disk and the list hold after it. Break: answer `Unknown` as unwritten,
/// or a sync that failed after a remove as gone for good.
#[tokio::test]
async fn each_fault_of_the_task_has_its_answer() {
    let rig = rig().await;
    let faults = &rig.files.faults;
    faults.fail(Step::Write, When::Before);
    let (status, body) = rig.add(serde_json::json!({"name": "a.example"})).await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-unwritten"))
    );
    assert!(!body.contains("secret_base64"), "{body}");
    assert!(rig.on_disk().is_empty());

    faults.clear();
    faults.fail(Step::SyncTsig, When::Before);
    let (status, body) = rig.add(serde_json::json!({"name": "a.example"})).await;
    assert_eq!(status, 201, "{body}");
    let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["durable"], false);
    assert!(answer["secret_base64"].is_string(), "{body}");
    assert_eq!(rig.on_disk(), ["a.example."]);
    let (status, body) = rig.remove("a.example").await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-uncertain"))
    );
    assert!(body.contains("crash can still bring it back"), "{body}");
    assert!(rig.on_disk().is_empty());

    faults.clear();
    faults.fail(Step::Rename, When::After);
    faults.fail(Step::Look, When::Before);
    let (status, body) = rig.add(serde_json::json!({"name": "b.example"})).await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-uncertain"))
    );
    assert!(!body.contains("secret_base64"), "{body}");
    let list = rig.list().await;
    assert_eq!(list["fault"], "unsettled");
    assert_eq!(list["keys"], serde_json::json!([]));
    faults.clear();
    // The next change reads the disk again.
    let (status, body) = rig.remove("b.example").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(rig.list().await["fault"], serde_json::Value::Null);

    // The secret task stops first, so the change that comes after it is refused.
    let Rig {
        stopper,
        forwarder,
        socket,
        serving,
        root: _root,
        _api,
        ..
    } = rig;
    stopper.stop().await;
    let body = serde_json::json!({"name": "late.example"}).to_string();
    let (status, body) = sent(&socket, "POST", PATH, Some(body)).await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-unwritten"))
    );
    tokio::time::timeout(DEADLINE, forwarder.stop())
        .await
        .unwrap();
    serving.abort();
}

/// A key file that does not read: the list names its word and no key, and a change is 503
/// `tsig-keys-unreadable`, with the file as it was. Break: write over a file that does not read.
#[tokio::test]
async fn a_key_file_that_does_not_read_refuses_each_change() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("secrets/tsig");
    std::fs::create_dir_all(&directory).unwrap();
    for path in [root.path().join("secrets"), directory.clone()] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = directory.join("keys.toml");
    std::fs::write(&file, b"not = [toml").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let rig = rig_over(root).await;
    let list = rig.list().await;
    assert_eq!(list["fault"], "not_toml");
    assert_eq!(list["keys"], serde_json::json!([]));
    let (status, body) = rig.add(serde_json::json!({"name": "a.example"})).await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-unreadable"))
    );
    assert!(body.contains("not_toml"), "{body}");
    let (status, body) = rig.remove("a.example").await;
    assert_eq!(
        (status, kind(&body)),
        (503, String::from("/problems/tsig-keys-unreadable"))
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"not = [toml");
    rig.stop().await;
}

/// A change that the secret task takes and whose reply goes with no answer, as where its work
/// panics or is cancelled after it took the ask: the route answers 503 `tsig-keys-uncertain` and
/// claims neither that the keys of before stand nor that no key serves, an add whose secret the
/// server made says that the secret is lost, and the line of each says that the change is not
/// certain. Break: map `Lost` to `Stopping`, or answer it as unwritten.
#[test]
fn a_change_whose_reply_is_lost_is_uncertain() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let root = tempfile::tempdir().unwrap();
        let served = TsigServed::open(&Files::new(root.path().to_owned()));
        let (control, asks) = TsigControl::channel();
        let api = api_over(control.with_wait(DEADLINE)).await;
        // A secret task that drops each ask with no answer. Before it drops the remove, a revision
        // that names its key lands: the route read the uses before it, and `Lost` does not prove
        // that the key stayed, so the task of the change reads the revision after it.
        let (secret_asks, mut taken) = mpsc::channel(1);
        let secrets = crate::secrets::Secrets {
            asks: secret_asks,
            book: crate::secrets::SecretBook::unset(),
            files: Files::new(root.path().to_owned()),
            seal: crate::secrets::seal_key::Seal::unread(Files::new(root.path().to_owned())),
        };
        let landing = Arc::clone(&api.live);
        let reader = tokio::spawn(async move {
            while let Some(ask) = taken.recv().await {
                if matches!(ask, crate::secrets::Ask::RemoveKey { .. }) {
                    landing.publish(naming(2, "lost.example"));
                }
                drop(ask);
            }
        });
        let forwarder = spawn(
            &tokio::runtime::Handle::current(),
            secrets,
            served,
            Arc::clone(&api.live),
            asks,
        );
        *kept = api.actor.clone();
        let made = serde_json::json!({"name": "made.example"}).to_string();
        let given = serde_json::json!({"name": "given.example", "secret_text": GIVEN}).to_string();
        let answers = [
            sent(&api.socket, "POST", PATH, Some(made)).await,
            sent(&api.socket, "POST", PATH, Some(given)).await,
            sent(&api.socket, "DELETE", &format!("{PATH}/lost.example"), None).await,
        ];
        for (status, body) in &answers {
            assert_eq!(
                (*status, kind(body)),
                (503, String::from("/problems/tsig-keys-uncertain")),
                "{body}"
            );
            assert!(body.contains("ended before it answered"), "{body}");
            assert!(!body.contains("stand"), "{body}");
            assert!(!body.contains("holds no key"), "{body}");
        }
        const LOST: &str = "A secret that the server made for this change is lost";
        assert!(answers[0].1.contains(LOST), "{}", answers[0].1);
        assert!(!answers[1].1.contains(LOST), "{}", answers[1].1);
        assert!(!answers[2].1.contains(LOST), "{}", answers[2].1);
        tokio::time::timeout(DEADLINE, forwarder.stop())
            .await
            .expect("the stop ended");
        reader.abort();
        api.serving.abort();
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 3, "{text}");
    for line in lines {
        assert!(line.contains("is not certain"), "{text}");
        assert!(line.contains("result=\"lost\""), "{text}");
    }
    // Break: no read of the revision on `Lost`.
    assert!(text.contains(&unheld("lost.example")), "{text}");
}

/// An add held past the wait of its route: the route answers 503 `tsig-keys-uncertain`, a second
/// change is 429 while the first runs, the body stays charged, and once it is let go, the key is
/// on the disk, its one line names the actor, and the permit and the budget are free. Break: drop
/// the permit when the route gives up, or drop `keep` before the work of the secret task.
#[test]
fn an_add_past_the_wait_finishes_logs_and_frees_its_permit() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = Arc::new(rig().await);
        *kept = rig.actor.clone();
        let (reached, release) = rig.files.faults.hold(Step::Rename);
        let adding = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.add(serde_json::json!({"name": "held.example"})).await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        past_the_wait().await;
        let (status, body) = tokio::time::timeout(DEADLINE, adding)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (status, kind(&body)),
            (503, String::from("/problems/tsig-keys-uncertain"))
        );
        assert!(body.contains("make it again"), "{body}");
        assert_eq!(
            rig.bodies.protected_in_flight(),
            // The limit of the body of the row, which a wiped body takes whole.
            4096,
            "the held add keeps the charge of its body past the 503"
        );
        assert_eq!(rig.remove("other.example").await.0, 429);
        release.send(()).unwrap();
        let freed = tokio::time::timeout(DEADLINE, async {
            loop {
                match rig.remove("held.example").await {
                    (429, _) => tokio::time::sleep(Duration::from_millis(20)).await,
                    answer => break answer,
                }
            }
        })
        .await
        .expect("the permit came free");
        assert_eq!(freed.0, 200, "{}", freed.1);
        let whole = tokio::time::timeout(DEADLINE, async {
            while rig.bodies.protected_in_flight() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(whole.is_ok(), "the budget is whole once the add ended");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    let lines = changes_of(&text, &actor);
    // The held add and the remove. The refused second change reached no task.
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("added a TSIG key"), "{text}");
    assert!(lines[1].contains("removed a TSIG key"), "{text}");
}

/// Each change held past the wait of its route is 503 `tsig-keys-uncertain`, and only the add whose
/// secret the server made says that the secret is lost: an add of a given secret and a remove do
/// not tell the admin to make the key again. Break: build the detail of a change with no answer
/// with the sentence of a made secret for every change.
#[test]
fn only_a_made_secret_past_the_wait_is_named_lost() {
    const LOST: &str = "A secret that the server made for this change is lost";
    traced(false, |_| async move {
        let rig = Arc::new(rig().await);
        let given = |name: &str| serde_json::json!({"name": name, "secret_text": GIVEN});
        assert_eq!(rig.add(given("gone.example")).await.0, 201);
        let cases = [
            (
                "POST",
                Some(serde_json::json!({"name": "made.example"})),
                true,
            ),
            ("POST", Some(given("given.example")), false),
            ("DELETE", None, false),
        ];
        for (method, body, made) in cases {
            // The change before has ended, its permit with it.
            tokio::time::timeout(DEADLINE, async {
                while rig.remove("none.example").await.0 == 429 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the permit came free");
            let (reached, release) = rig.files.faults.hold(Step::Rename);
            let sending = tokio::spawn({
                let rig = Arc::clone(&rig);
                async move {
                    match body {
                        Some(body) => rig.add(body).await,
                        None => rig.remove("gone.example").await,
                    }
                }
            });
            tokio::time::timeout(DEADLINE, reached)
                .await
                .unwrap()
                .unwrap();
            past_the_wait().await;
            let (status, body) = tokio::time::timeout(DEADLINE, sending)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (status, kind(&body)),
                (503, String::from("/problems/tsig-keys-uncertain")),
                "{method}: {body}"
            );
            assert!(body.contains("its result did not come"), "{body}");
            assert_eq!(body.contains(LOST), made, "{method}: {body}");
            release.send(()).unwrap();
        }
        tokio::time::timeout(DEADLINE, async {
            while rig.remove("none.example").await.0 == 429 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the permit came free");
        let mut held = rig.on_disk();
        held.sort();
        assert_eq!(held, ["given.example.", "made.example."]);
        Arc::into_inner(rig).unwrap().stop().await;
    });
}

/// The stop with an add held: it answers a change that waits with `Stopping` and a list from the
/// file, waits for the held add, and returns once it is logged, with each permit back. Break: end
/// the stop without the join of the held change.
#[test]
fn the_stop_answers_what_waits_and_joins_a_held_change() {
    let text = traced(false, |_| async move {
        let root = tempfile::tempdir().unwrap();
        let files = Files::new(root.path().to_owned());
        let served = TsigServed::open(&files);
        let (secrets, stopper, _) = crate::secrets::spawn(
            &tokio::runtime::Handle::current(),
            files.clone(),
            crate::secrets::SecretBook::unset(),
            (None, None),
            served.clone(),
        );
        let (asks, waiting) = mpsc::channel(4);
        let live = Arc::new(settings::Live::new(naming(1, "unnamed.example")));
        let forwarder = spawn(
            &tokio::runtime::Handle::current(),
            secrets,
            served.clone(),
            Arc::clone(&live),
            waiting,
        );
        let permits = Arc::new(tokio::sync::Semaphore::new(4));
        let ask = |name: &str| {
            let (reply, answer) = oneshot::channel();
            let ask = TsigAsk::Change(KeyAsk {
                change: KeyChange::Add {
                    name: Name::from_text(name).unwrap(),
                    algorithm: TsigAlgorithm::HmacSha256,
                    secret: AddSecret::Given(zeroize::Zeroizing::new(GIVEN.as_bytes().to_vec())),
                },
                actor: String::from("account-0042"),
                reply,
                permit: Arc::clone(&permits).try_acquire_owned().unwrap(),
                keep: None,
            });
            (ask, answer)
        };
        let (reached, release) = files.faults.hold(Step::Rename);
        let (held, abandoned) = ask("held.example");
        asks.send(held).await.unwrap();
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        drop(abandoned);
        // Neither of these is read before the stop: the runtime has one thread, and nothing
        // yields between the sends and the stop.
        let (waiting_change, waiting_answer) = ask("waiting.example");
        asks.try_send(waiting_change).unwrap();
        let (list, listed) = oneshot::channel();
        asks.try_send(TsigAsk::List(list)).unwrap();
        let mut stopping = std::pin::pin!(forwarder.stop());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stopping.as_mut())
                .await
                .is_err(),
            "the stop ended with a change held"
        );
        assert!(matches!(
            tokio::time::timeout(DEADLINE, waiting_answer)
                .await
                .unwrap()
                .unwrap(),
            Err(KeyFailed::Stopping)
        ));
        let listed = tokio::time::timeout(DEADLINE, listed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(listed, KeyList::Keys(Vec::new()));
        release.send(()).unwrap();
        tokio::time::timeout(DEADLINE, stopping)
            .await
            .expect("the stop ended");
        assert!(matches!(&*served.held(), Held::Set(file) if file.len() == 1));
        assert_eq!(permits.available_permits(), 4);
        tokio::time::timeout(DEADLINE, stopper.stop())
            .await
            .unwrap();
    });
    let lines = changes_of(&text, "account-0042");
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("result=\"stopping\"")),
        "{text}"
    );
    assert!(
        lines.iter().any(|line| line.contains("added a TSIG key")),
        "{text}"
    );
}

/// The forms that a secret can take in text: base64, hex in both cases, the text itself where it
/// is UTF-8, and its JSON string.
fn forms(octets: &[u8]) -> Vec<String> {
    let hex: String = octets.iter().map(|octet| format!("{octet:02x}")).collect();
    let mut forms = vec![
        base64::engine::general_purpose::STANDARD.encode(octets),
        hex.to_uppercase(),
        hex,
    ];
    if let Ok(text) = std::str::from_utf8(octets) {
        forms.push(text.to_owned());
        forms.push(
            serde_json::to_string(text)
                .unwrap()
                .trim_matches('"')
                .to_owned(),
        );
    }
    forms
}

/// A given secret and a made one, through an add, each refusal of the task, a change held past its
/// wait, and the stop: no line of the log at `trace`, in either form and in any decoded string of
/// a JSON line, holds a form of one, and no answer but the one 201 of the made secret holds it.
/// Break: log the secret in the line of a change, or put it in a problem.
#[test]
fn no_answer_and_no_line_holds_a_secret() {
    for json in [false, true] {
        let mut answers = Vec::new();
        let mut made = Vec::new();
        let (kept, kept_made) = (&mut answers, &mut made);
        let text = traced(json, |_| async move {
            let rig = rig().await;
            let given = serde_json::json!({"name": "given.example", "secret_text": GIVEN});
            kept.push(rig.add(given.clone()).await);
            kept.push(rig.add(given.clone()).await);
            let (status, body) = rig.add(serde_json::json!({"name": "made.example"})).await;
            assert_eq!(status, 201, "{body}");
            let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(answer["secret_base64"].is_string(), "{body}");
            *kept_made = base64::engine::general_purpose::STANDARD
                .decode(answer["secret_base64"].as_str().unwrap())
                .unwrap();
            rig.files.faults.fail(Step::Write, When::Before);
            kept.push(
                rig.add(serde_json::json!({"name": "w.example", "secret_text": GIVEN}))
                    .await,
            );
            rig.files.faults.clear();
            rig.files.faults.fail(Step::Rename, When::After);
            rig.files.faults.fail(Step::Look, When::Before);
            kept.push(rig.add(serde_json::json!({"name": "u.example"})).await);
            rig.files.faults.clear();
            let (reached, release) = rig.files.faults.hold(Step::Rename);
            let held = rig.add(serde_json::json!({"name": "h.example"}));
            let (answer, _) = tokio::join!(held, async {
                tokio::time::timeout(DEADLINE, reached)
                    .await
                    .unwrap()
                    .unwrap();
                past_the_wait().await;
            });
            kept.push(answer);
            release.send(()).unwrap();
            // The held add ends on its own time: the list waits for its key, and the remove for
            // its permit.
            let list = tokio::time::timeout(DEADLINE, async {
                loop {
                    let list = rig.list().await;
                    if list["keys"].as_array().is_some_and(|keys| keys.len() == 4) {
                        break list;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the held add ended");
            kept.push((200, list.to_string()));
            let removed = tokio::time::timeout(DEADLINE, async {
                loop {
                    match rig.remove("given.example").await {
                        (429, _) => tokio::time::sleep(Duration::from_millis(20)).await,
                        answer => break answer,
                    }
                }
            })
            .await
            .expect("the permit came free");
            kept.push(removed);
            rig.stop().await;
        });
        let secrets = [GIVEN.as_bytes().to_vec(), made.clone()];
        for secret in &secrets {
            for form in forms(secret) {
                assert!(!text.contains(&form), "the log holds a secret: {text}");
            }
        }
        if json {
            for line in text.lines() {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                no_secret_in(&value, &secrets);
            }
        }
        for (_, body) in &answers {
            for secret in &secrets {
                for form in forms(secret) {
                    assert!(!body.contains(&form), "{body}");
                }
            }
        }
        let had: Vec<(u16, String)> = answers
            .iter()
            .map(|(status, body)| match *status {
                200 | 201 => (*status, String::new()),
                _ => (*status, kind(body)),
            })
            .collect();
        let problem = |status, name: &str| (status, format!("/problems/{name}"));
        assert_eq!(
            had,
            [
                (201, String::new()),
                problem(409, "tsig-key-exists"),
                problem(503, "tsig-keys-unwritten"),
                problem(503, "tsig-keys-uncertain"),
                problem(503, "tsig-keys-uncertain"),
                (200, String::new()),
                (200, String::new()),
            ],
            "{answers:?}"
        );
    }
}

/// No string in `value` holds a form of a secret, read after its JSON escapes.
fn no_secret_in(value: &serde_json::Value, secrets: &[Vec<u8>]) {
    match value {
        serde_json::Value::String(text) => {
            for secret in secrets {
                for form in forms(secret) {
                    assert!(!text.contains(&form), "a line holds a secret");
                }
            }
        }
        serde_json::Value::Array(items) => {
            items.iter().for_each(|item| no_secret_in(item, secrets))
        }
        serde_json::Value::Object(members) => {
            for (key, item) in members {
                no_secret_in(&serde_json::Value::String(key.clone()), secrets);
                no_secret_in(item, secrets);
            }
        }
        _ => {}
    }
}

/// No `Debug` of the moves of a made secret holds it, and the buffer moves with no copy. Break:
/// copy the text in `into_text`.
#[test]
fn a_made_secret_moves_into_the_answer_with_no_copy() {
    let made = super::super::MadeSecret(zeroize::Zeroizing::new(String::from("TUFSS0VSLW1hZGU=")));
    let at = made.expose().as_ptr();
    let shown = ShownSecret::new(made.into_text());
    assert_eq!(shown.expose().as_ptr(), at);
    assert!(!format!("{shown:?}").contains("TUFSS0VS"));
}

/// A snapshot of revision `revision` whose zone `home` names the key `key` in its one rule of
/// transfers.
fn naming(revision: u64, key: &str) -> settings::Snapshot {
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let rule = zone::TransferRule::with_keys(Vec::new(), vec![Name::from_text(key).unwrap()]);
    let rules = zone::TransferRules::new(vec![rule.unwrap()]);
    let zone = zone::Zone::read(
        zone::ZoneId::new("home").unwrap(),
        Name::from_text("home.example").unwrap(),
        records,
    )
    .unwrap()
    .with_overrides(zone::Overrides::new(None, None, None).with_transfer(rules));
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()),
    )
}

/// The words of the warning of the zone `home` that names `key`, which the server does not hold.
fn unheld(key: &str) -> String {
    format!("zone home names the key {key}, which this server does not hold")
}

/// Wait until the capture `kept` holds `words`, within [`DEADLINE`].
async fn logged_within(kept: &Kept, words: &str) {
    let found = tokio::time::timeout(DEADLINE, async {
        while !kept.text().contains(words) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(found.is_ok(), "no line {words:?} in {}", kept.text());
}

/// How a held remove ends in [`a_remove_reads_the_revision_however_its_route_ends`].
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The route waits and answers 200.
    Answered,
    /// The wait of the route passes before the remove answers: 503 uncertain.
    PastTheWait,
    /// The caller goes away while the remove is held.
    CallerGone,
    /// The sync after the rename fails: the key is gone and not durable.
    NotDurable,
    /// The look after a failed rename fails: the result is not known.
    Unknown,
}

/// A remove held at its rename, a revision that names the key landed while it is held, then the
/// remove let go: the task of the change reads the revision in force after the remove and warns,
/// however the route ends. The route read the uses before the revision, so it answered no 409.
/// Breaks: the second read in the handler alone, which a route past its wait or a caller gone
/// never makes; the read on `durable: true` alone; the read on `Removed` alone.
#[test]
fn a_remove_reads_the_revision_however_its_route_ends() {
    traced(false, |kept| async move {
        for (at, ends) in [
            Ends::Answered,
            Ends::PastTheWait,
            Ends::CallerGone,
            Ends::NotDurable,
            Ends::Unknown,
        ]
        .into_iter()
        .enumerate()
        {
            let rig = Arc::new(rig().await);
            let key = format!("case{at}.example");
            let (status, body) = rig.add(serde_json::json!({"name": key.clone()})).await;
            assert_eq!(status, 201, "{body}");
            let faults = &rig.files.faults;
            match ends {
                Ends::NotDurable => faults.fail(Step::SyncTsig, When::Before),
                Ends::Unknown => {
                    faults.fail(Step::Rename, When::After);
                    faults.fail(Step::Look, When::Before);
                }
                _ => {}
            }
            let (reached, release) = faults.hold(Step::Rename);
            let removing = tokio::spawn({
                let rig = Arc::clone(&rig);
                let key = key.clone();
                async move { rig.remove(&key).await }
            });
            tokio::time::timeout(DEADLINE, reached)
                .await
                .unwrap()
                .unwrap();
            rig.live.publish(naming(2, &key));
            match ends {
                Ends::PastTheWait => past_the_wait().await,
                Ends::CallerGone => removing.abort(),
                _ => {}
            }
            release.send(()).unwrap();
            logged_within(&kept, &unheld(&key)).await;
            if !matches!(ends, Ends::CallerGone) {
                let (status, body) = tokio::time::timeout(DEADLINE, removing)
                    .await
                    .unwrap()
                    .unwrap();
                let wanted = match ends {
                    Ends::Answered => 200,
                    _ => 503,
                };
                assert_eq!(status, wanted, "{ends:?}: {body}");
            }
            rig.files.faults.clear();
            Arc::into_inner(rig).unwrap().stop().await;
        }
    });
}

/// A snapshot of revision `revision` whose `[zones]` and zone `home` name the key `key` for their
/// NOTIFY, and no rule names it.
fn notifying(revision: u64, key: &str) -> settings::Snapshot {
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let zone = zone::Zone::read(
        zone::ZoneId::new("home").unwrap(),
        Name::from_text("home.example").unwrap(),
        records,
    )
    .unwrap()
    .with_overrides(
        zone::Overrides::new(None, None, None).with_notify_key(Some(Name::from_text(key).unwrap())),
    );
    let raw: settings::raw::Server =
        toml::from_str(&format!("[zones]\nnotify_key = {key:?}\n")).unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        server,
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()),
    )
}

/// A remove held at its rename, and a revision landed meanwhile whose `[zones]` and zone name the
/// key for their NOTIFY: after the remove, each file warns in the words of a NOTIFY that stops, and
/// neither in the words of a rule. Break: the words of a rule for every place.
#[test]
fn a_remove_of_the_key_of_a_notify_warns_that_the_notify_stops() {
    let text = traced(false, |kept| async move {
        let rig = Arc::new(rig().await);
        let key = "notify.example";
        let (status, body) = rig.add(serde_json::json!({"name": key})).await;
        assert_eq!(status, 201, "{body}");
        let (reached, release) = rig.files.faults.hold(Step::Rename);
        let removing = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.remove(key).await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        rig.live.publish(notifying(2, key));
        release.send(()).unwrap();
        logged_within(
            &kept,
            "zone home names the key notify.example for its NOTIFY, which this server does not \
             hold, so it sends no NOTIFY",
        )
        .await;
        logged_within(
            &kept,
            "[zones] names the key notify.example for the NOTIFY of its zones, which this server \
             does not hold, so they send no NOTIFY",
        )
        .await;
        let (status, body) = tokio::time::timeout(DEADLINE, removing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200, "{body}");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    assert!(!text.contains(&unheld("notify.example")), "{text}");
    assert!(
        !text.contains("[[zones.transfer.allow]] names the key"),
        "{text}"
    );
}

/// A remove of a key that the revision in force does not name logs no warning of a missing key.
/// Break: the line written for each remove.
#[test]
fn a_remove_of_a_key_that_no_rule_names_warns_nothing() {
    let text = traced(false, |_| async move {
        let rig = rig().await;
        rig.live.publish(naming(2, "other.example"));
        let (status, body) = rig.add(serde_json::json!({"name": "free.example"})).await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(rig.remove("free.example").await.0, 200);
        rig.stop().await;
    });
    assert!(!text.contains("names the key free.example"), "{text}");
}

/// A snapshot of revision `revision` whose secondary `home` names the key `key` in a rule of
/// `[[update.forward]]` of `key` alone and in one with `from`, whose secondary `relay` names it in a
/// rule with `from` alone, and whose zone `xfer` names it in a rule of transfers.
fn forwarding(revision: u64, key: &str) -> settings::Snapshot {
    let name = Name::from_text(key).unwrap();
    let with_from = || {
        zone::TransferRule::with_keys(
            vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()],
            vec![name.clone()],
        )
        .unwrap()
    };
    let secondary = |id: &str, rules: Vec<zone::TransferRule>| {
        zone::Zone::unloaded(
            zone::ZoneId::new(id).unwrap(),
            Name::from_text(&format!("{id}.example")).unwrap(),
        )
        .with_overrides(
            zone::Overrides::default().with_update_forward(zone::UpdateForward::new(rules)),
        )
    };
    let home = secondary(
        "home",
        vec![
            zone::TransferRule::with_keys(Vec::new(), vec![name.clone()]).unwrap(),
            with_from(),
        ],
    );
    let relay = secondary("relay", vec![with_from()]);
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let rules = zone::TransferRules::new(vec![
        zone::TransferRule::with_keys(Vec::new(), vec![name]).unwrap(),
    ]);
    let xfer = zone::Zone::read(
        zone::ZoneId::new("xfer").unwrap(),
        Name::from_text("xfer.example").unwrap(),
        records,
    )
    .unwrap()
    .with_overrides(zone::Overrides::default().with_transfer(rules));
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(vec![home, relay, xfer], zone::Served::Upstream).unwrap()),
    )
}

/// A remove held at its rename, and a revision landed meanwhile that names the key in rules of
/// `[[update.forward]]` and in a rule of transfers: after the remove, the zone of the transfer
/// warns, and so does `home`, whose rule of `key` alone then forwards nobody. `relay`, whose one
/// rule has `from`, does not warn, since its rule then reads the name as a key that the server
/// does not hold. Breaks: the filter of the forward places taken out (`relay` warns), and the
/// filter of every forward place (`home` does not warn).
#[test]
fn a_remove_of_a_key_of_a_forward_warns_of_the_other_rules_alone() {
    let text = traced(false, |kept| async move {
        let rig = Arc::new(rig().await);
        let key = "forward.example";
        let (status, body) = rig.add(serde_json::json!({"name": key})).await;
        assert_eq!(status, 201, "{body}");
        let (reached, release) = rig.files.faults.hold(Step::Rename);
        let removing = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.remove(key).await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        rig.live.publish(forwarding(2, key));
        release.send(()).unwrap();
        logged_within(
            &kept,
            "zone xfer names the key forward.example, which this server does not hold",
        )
        .await;
        logged_within(&kept, &unheld("forward.example")).await;
        let (status, body) = tokio::time::timeout(DEADLINE, removing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200, "{body}");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    assert!(
        !text.contains("zone relay names the key forward.example"),
        "{text}"
    );
    assert_eq!(
        text.matches(&unheld("forward.example")).count(),
        1,
        "{text}"
    );
}

/// The stop with a remove held at its rename and a revision that names the key landed meanwhile:
/// the stop joins the change, so its read of the revision and its warning come before the stop
/// returns. Break: the read in a task spawned outside the set that the stop joins.
#[test]
fn the_stop_joins_the_read_of_a_held_remove() {
    traced(false, |kept| async move {
        let root = tempfile::tempdir().unwrap();
        let files = Files::new(root.path().to_owned());
        let served = TsigServed::open(&files);
        let (secrets, stopper, _) = crate::secrets::spawn(
            &tokio::runtime::Handle::current(),
            files.clone(),
            crate::secrets::SecretBook::unset(),
            (None, None),
            served.clone(),
        );
        let (asks, waiting) = mpsc::channel(4);
        let live = Arc::new(settings::Live::new(naming(1, "unnamed.example")));
        let forwarder = spawn(
            &tokio::runtime::Handle::current(),
            secrets,
            served.clone(),
            Arc::clone(&live),
            waiting,
        );
        let permits = Arc::new(tokio::sync::Semaphore::new(4));
        let ask = |change: KeyChange| {
            let (reply, answer) = oneshot::channel();
            let ask = TsigAsk::Change(KeyAsk {
                change,
                actor: String::from("account-0042"),
                reply,
                permit: Arc::clone(&permits).try_acquire_owned().unwrap(),
                keep: None,
            });
            (ask, answer)
        };
        let name = || Name::from_text("held.example").unwrap();
        let (added, answer) = ask(KeyChange::Add {
            name: name(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: AddSecret::Given(zeroize::Zeroizing::new(GIVEN.as_bytes().to_vec())),
        });
        asks.send(added).await.unwrap();
        assert!(
            tokio::time::timeout(DEADLINE, answer)
                .await
                .unwrap()
                .unwrap()
                .is_ok()
        );
        let (reached, release) = files.faults.hold(Step::Rename);
        let (removed, _answer) = ask(KeyChange::Remove { name: name() });
        asks.send(removed).await.unwrap();
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        live.publish(naming(2, "held.example"));
        let mut stopping = std::pin::pin!(forwarder.stop());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stopping.as_mut())
                .await
                .is_err(),
            "the stop ended with a change held"
        );
        release.send(()).unwrap();
        tokio::time::timeout(DEADLINE, stopping)
            .await
            .expect("the stop ended");
        let text = kept.text();
        assert!(text.contains(&unheld("held.example")), "{text}");
        tokio::time::timeout(DEADLINE, stopper.stop())
            .await
            .unwrap();
    });
}

/// A snapshot of revision `revision` whose secondary `corp` names the key `key` for its primaries,
/// and no rule and no NOTIFY name it.
fn of_the_primaries(revision: u64, key: &str) -> settings::Snapshot {
    let primaries = vec!["10.0.0.53:53".parse().unwrap()];
    let notifiers = zone::Notifiers::new(primaries, None)
        .unwrap()
        .with_key(Some(Name::from_text(key).unwrap()));
    let zone = zone::Zone::unloaded(
        zone::ZoneId::new("corp").unwrap(),
        Name::from_text("corp.example").unwrap(),
    )
    .with_overrides(zone::Overrides::default().with_notifiers(Some(notifiers)));
    let raw: settings::raw::Server = toml::from_str("").unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        server,
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()),
    )
}

/// A remove held at its rename, and a revision landed meanwhile whose secondary names the key for
/// its primaries: after the remove, the file warns in the words of the primaries, and not in the
/// words of a rule. Break: the words of a rule for the place of the primaries.
#[test]
fn a_remove_of_the_key_of_the_primaries_warns_that_the_zone_stops() {
    let text = traced(false, |kept| async move {
        let rig = Arc::new(rig().await);
        let key = "xfr.example";
        let (status, body) = rig.add(serde_json::json!({"name": key})).await;
        assert_eq!(status, 201, "{body}");
        let (reached, release) = rig.files.faults.hold(Step::Rename);
        let removing = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.remove(key).await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        rig.live.publish(of_the_primaries(2, key));
        release.send(()).unwrap();
        logged_within(
            &kept,
            "Zone corp names TSIG key xfr.example in primary_key. This server does not hold that \
             key, so it rejects NOTIFY and cannot check or transfer the zone.",
        )
        .await;
        let (status, body) = tokio::time::timeout(DEADLINE, removing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200, "{body}");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    assert!(
        !text.contains("zone corp names the key xfr.example, which"),
        "{text}"
    );
}

/// A snapshot of revision `revision` whose secondary catalog zone `partner` names the key `key` in
/// the profile `g`, for the primaries of its members, and in a rule of `[member]`.
fn of_a_profile(revision: u64, key: &str) -> settings::Snapshot {
    let text = format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n[member]\n\
         [[member.transfer.allow]]\nkey = [\"{key}\"]\n[[group]]\nname = \"g\"\n\
         primary_key = \"{key}\"\n"
    );
    let raw: settings::raw::Zone = toml::from_str(&text).unwrap();
    let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml")).unwrap();
    let settings::zones::ZoneKind::SecondaryCatalog(catalog) = meta.kind().clone() else {
        panic!("a secondary catalog zone");
    };
    let id = zone::ZoneId::new("partner").unwrap();
    let primaries = vec!["10.0.0.4:53".parse().unwrap()];
    let zone = zone::Zone::unloaded(
        id.clone(),
        Name::from_text("catalog.partner.example").unwrap(),
    )
    .with_overrides(
        zone::Overrides::default().with_notifiers(zone::Notifiers::new(primaries, None)),
    );
    let raw: settings::raw::Server = toml::from_str("").unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        server,
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()),
    )
    .with_secondary_catalogs(Arc::new(std::collections::BTreeMap::from([(id, *catalog)])))
}

/// A remove held at its rename, and a revision landed meanwhile whose secondary catalog zone names
/// the key in a profile and in a rule of `[member]`: after the remove, each place warns in the
/// words of the warning of a revision, with its setting, and not in the words of the primaries of a
/// zone. Break: the words of the zone for a place of a profile.
#[test]
fn a_remove_of_the_key_of_a_profile_warns_at_its_place() {
    let text = traced(false, |kept| async move {
        let rig = Arc::new(rig().await);
        let key = "xfr.example";
        let (status, body) = rig.add(serde_json::json!({"name": key})).await;
        assert_eq!(status, 201, "{body}");
        let (reached, release) = rig.files.faults.hold(Step::Rename);
        let removing = tokio::spawn({
            let rig = Arc::clone(&rig);
            async move { rig.remove(key).await }
        });
        tokio::time::timeout(DEADLINE, reached)
            .await
            .unwrap()
            .unwrap();
        rig.live.publish(of_a_profile(2, key));
        release.send(()).unwrap();
        logged_within(
            &kept,
            "catalog partner names the key xfr.example in group[0].primary_key, which this server \
             does not hold, so each member that takes it rejects NOTIFY and checks and transfers \
             nothing",
        )
        .await;
        logged_within(
            &kept,
            "catalog partner names the key xfr.example in member.transfer.allow[0].key, which this \
             server does not hold, so the rule allows nobody by it",
        )
        .await;
        let (status, body) = tokio::time::timeout(DEADLINE, removing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200, "{body}");
        Arc::into_inner(rig).unwrap().stop().await;
    });
    assert!(!text.contains("Zone partner names TSIG key"), "{text}");
}
