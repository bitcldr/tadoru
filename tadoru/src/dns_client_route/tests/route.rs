//! The route `POST /api/dns-client` over the socket of the API, through the real task of this
//! module, with the fake network part of the tests: the whole channel, a task that panics, and a
//! refused target. Each wait has a bound that fails rather than hangs.

use std::path::Path;
use tadoru_core::UnixSeconds;

use http_body_util::BodyExt as _;

use super::*;

/// The bound of every wait of these tests.
const BOUND: Duration = Duration::from_secs(10);
/// A token of the operator that [`operator_state`] makes.
const TOKEN: &str = "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// The state of an API whose one account is an operator that holds [`TOKEN`], with `control`
/// behind the route of the DNS client.
fn operator_state(dir: &Path, control: DnsClientControl) -> api::ApiState {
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
            "operator",
            tadoru_core::Role::Operator,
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
        account: Some(account.id),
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
    api::ApiState {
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
        dns_client: Some(control),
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
        tsig_control: None,
        stubs_in_force: api::Published::default(),
        stub_refresh: None,
        secondary_refresh: None,
        anames: api::Published::default(),
        info: None,
        serving: None,
        logs: None,
    }
}

/// The API on a socket of a temporary directory, with the task of this module behind it.
pub(super) struct Rig {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn rig() -> Rig {
    let (control, _publish, _held, _go) = started(Vec::new());
    rig_on(control).await
}

/// The API on a socket, with `control` behind the route.
async fn rig_on(control: DnsClientControl) -> Rig {
    rig_with(control, |_| {}).await
}

/// The same, with `prepare` run on the state of the API before it is served, such as to put a zone
/// in its configuration.
pub(super) async fn rig_with(
    control: DnsClientControl,
    prepare: impl FnOnce(&api::ApiState),
) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let state = operator_state(dir.path(), control);
    prepare(&state);
    let runtime_dir = dir.path().join("run");
    let socket = runtime_dir.join(api::SOCKET);
    let serving = tokio::spawn(async move { api::serve(&runtime_dir, state).await });
    tokio::time::timeout(BOUND, async {
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the socket is served");
    Rig {
        _dir: dir,
        socket,
        serving,
    }
}

impl Rig {
    /// One question of `name` to `server` over a new connection of the socket, with the token: the
    /// status and the body.
    pub(super) async fn ask(&self, server: &str, name: &str) -> (u16, serde_json::Value) {
        let body = json!({"server": server, "name": name}).to_string();
        let request = hyper::Request::builder()
            .method("POST")
            .uri("/api/dns-client")
            .header("content-type", "application/json");
        self.send(request, body).await
    }

    /// `request` with `body`, over a new connection of the socket, with the token and the host
    /// added: the status and the body as JSON, or `null` where it does not read as JSON.
    pub(super) async fn send(
        &self,
        request: hyper::http::request::Builder,
        body: String,
    ) -> (u16, serde_json::Value) {
        tokio::time::timeout(BOUND, async {
            let stream = tokio::net::UnixStream::connect(&self.socket).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let request = request
                .header("host", "localhost")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(http_body_util::Full::new(hyper::body::Bytes::from(body)))
                .unwrap();
            let answer = sender.send_request(request).await.unwrap();
            let status = answer.status().as_u16();
            let bytes = answer.into_body().collect().await.unwrap().to_bytes();
            let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (status, body)
        })
        .await
        .expect("an answer within the bound")
    }

    /// The same, asked again while the permit of an earlier query is not back yet: only a
    /// `dns-client-busy` is asked again.
    pub(super) async fn ask_when_free(&self, server: &str, name: &str) -> (u16, serde_json::Value) {
        let deadline = std::time::Instant::now() + BOUND;
        loop {
            let answer = self.ask(server, name).await;
            if answer.1["type"] != "/problems/dns-client-busy" {
                return answer;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the permit did not come back: {}",
                answer.1
            );
            tokio::task::yield_now().await;
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// An operator asks through the socket, the guard, the handler, the channel, the task and its
/// network part, and the answer holds the message and the time of the attempt. Break: send the
/// route nothing, or answer it before the task.
#[tokio::test]
async fn an_operator_asks_through_the_whole_channel() {
    let rig = rig().await;
    let (status, body) = rig.ask("192.0.2.53", "whole.test").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["outcome"], "answered", "{body}");
    assert_eq!(body["server"]["address"], "192.0.2.53", "{body}");
    assert_eq!(body["attempts"][0]["transport"], "udp", "{body}");
    assert_eq!(body["attempts"][0]["elapsed_us"], 900, "{body}");
    assert_eq!(
        body["message"]["question"][0]["name"], "whole.test.",
        "{body}"
    );
}

/// A query whose task panics after its acceptance answers 503 `dns-client-unavailable`, and the
/// next query runs. Break: let the handler wait for the task past the panic.
#[tokio::test]
async fn a_query_whose_task_panics_is_503_and_the_next_runs() {
    let rig = rig().await;
    let (status, body) = rig.ask("192.0.2.53", Trip::AfterAccept.name()).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["type"], "/problems/dns-client-unavailable", "{body}");
    let (status, body) = rig.ask_when_free("192.0.2.53", "next.test").await;
    assert_eq!(status, 200, "{body}");
}

/// A loopback target that no listener holds is 422 `target-refused`, and the task writes its
/// warning. Break: answer the refusal with 200.
#[tokio::test]
async fn a_refused_target_through_the_route() {
    let rig = rig().await;
    let (_guard, read) = capture();
    let (status, body) = rig.ask("127.0.0.1:5353", "refused.test").await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["type"], "/problems/target-refused", "{body}");
    assert_eq!(body["setting"], "server", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1 is loopback"),
        "{body}"
    );
    let line = read();
    assert!(line.contains("the DNS client refused a target"), "{line}");
}

/// A lookup that gives every host name the loopback address `127.0.0.1` for A, and no address for
/// AAAA.
fn loopback(
    name: Name<'static>,
    qtype: RecordType,
) -> std::pin::Pin<Box<dyn Future<Output = Lookup> + Send>> {
    Box::pin(async move {
        let answers = match qtype {
            RecordType::A => vec![dns_proto::Record::new(
                name,
                dns_proto::Class::IN,
                dns_proto::Ttl::new(60).unwrap(),
                dns_proto::RData::A([127, 0, 0, 1].into()),
            )],
            _ => Vec::new(),
        };
        Lookup::Answered {
            rcode: dns_proto::Rcode::NOERROR,
            answers,
            authorities: Vec::new(),
            timed_out: false,
        }
    })
}

/// A host name whose every address the rule refuses answers `200` with the outcome `refused`, not
/// `422`: the task took the query before the lookup, so it counts in the 60 of a minute. After it,
/// 59 more queries are taken and the next one is `429 dns-client-rate`. Break: refuse a host name
/// before the acceptance.
#[tokio::test]
async fn a_refused_host_name_answers_200_and_counts() {
    let (control, asks) = DnsClientControl::channel();
    let (_publish, listeners) = watch::channel(Arc::<[DnsListener]>::from(Vec::new()));
    let held: Held = Arc::default();
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    let asking = Asking {
        live: Arc::new(settings::Live::starting()),
        listeners,
        transports: Transports::new(resolver::SocketBudget::new(8)),
    };
    tokio::spawn(answer_with(asking, asks, loopback, far, fake(&held, &go)));
    let rig = rig_on(control).await;
    let (status, body) = rig.ask("dns.example", "named.test").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["outcome"], "refused", "{body}");
    assert_eq!(body["server"]["host_name"], "dns.example", "{body}");
    assert!(
        body["problem"].as_str().unwrap().contains("127.0.0.1"),
        "{body}"
    );
    for _ in 1..DnsClientControl::PLACES {
        let (status, body) = rig.ask_when_free("192.0.2.53", "next.test").await;
        assert_eq!(status, 200, "{body}");
    }
    let (status, body) = rig.ask_when_free("192.0.2.53", "over.test").await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["type"], "/problems/dns-client-rate", "{body}");
}
