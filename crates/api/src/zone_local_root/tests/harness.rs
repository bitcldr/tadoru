//! A server of the tests with a local root: a copy loads through the load of the applier, the look of the slot is a value that a
//! test sets, and the report of the task is a value that a test stores.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tadoru_core::Role;
use zone::copy::{CopyTries, RootRecords};

use crate::zone_local_root::LocalRootSeen;
use crate::zones::tests::{call, get};

/// The `zone.toml` of the local root `root`, with the built-in list.
pub(crate) const ROOT_META: &str = "name = \".\"\nkind = \"local_root\"\n";

/// A `server.toml` that walks from the root and validates.
pub(crate) const RECURSE: &str = "resolution = \"recurse\"\n";

/// A week, the EXPIRE of the SOA of each copy.
const WEEK: u64 = 604_800;

pub(crate) fn root_id() -> zone::ZoneId {
    zone::ZoneId::new("root").unwrap()
}

pub(crate) fn secs(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

pub(crate) fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A server over its own roots, beside the auth store of a server of the tests.
pub(crate) struct Rooted {
    _auth: tempfile::TempDir,
    own: tempfile::TempDir,
    pub(crate) state: crate::ApiState,
    pub(crate) manager: Arc<config::ConfigManager>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    seen: Arc<Mutex<LocalRootSeen>>,
    /// What runs once inside the next look of the slot, as the task can act while a read looks.
    during: Arc<Mutex<Option<During>>>,
    /// The token of the use at each look, in order: `None` where the revision is not usable.
    usable: Arc<Mutex<Vec<Option<u64>>>>,
    /// The other end of the asks of `state.secondary_refresh`, which no task reads. `None` once a
    /// test closes the queue.
    pub(crate) asks: Arc<Mutex<Option<tokio::sync::mpsc::Receiver<zone::RefreshAsk>>>>,
}

/// An ask of the refresh that a test counts: the id, the `full` and the token of the local root.
pub(crate) type Asked = (zone::ZoneId, bool, Option<u64>);

/// What a test makes happen inside a look of the slot.
pub(crate) enum During {
    /// The task publishes this report.
    Publish(CopyTries),
    /// The task ends, and its queue of asks closes.
    Close,
}

/// A server whose caller is of `role`, whose first revision holds the primary `plain.test`, the
/// local root `root` of `meta`, and the `server.toml` `server`. It starts with its witness, as the
/// binary starts. Its report of the tries is empty, its look says the slot is unloaded, and its
/// end of the refresh queues each ask in `asks`.
pub(crate) fn rooted(role: Role, meta: &str, server: &str) -> Rooted {
    rooted_with(role, Some(meta), server)
}

/// [`rooted`] with no local root in the first revision, where `meta` is `None`.
pub(crate) fn rooted_with(role: Role, meta: Option<&str>, server: &str) -> Rooted {
    let (auth, mut state, _manager, _token) = crate::testing::served_as(role);
    let own = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: own.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let now = i64::try_from(now_seconds()).unwrap();
    let file = |path: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.to_owned(),
    };
    let mut files = vec![
        file(
            "zones/plain-test/zone.toml",
            "name = \"plain.test\"\nkind = \"primary\"\n",
        ),
        file(
            "zones/plain-test/records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.7\n",
        ),
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("server.toml"),
            content: server.to_owned(),
        },
    ];
    if let Some(meta) = meta {
        files.push(file("zones/root/zone.toml", meta));
    }
    let open = || config::ConfigManager::open(&roots).unwrap();
    let writer = open();
    writer
        .submit(
            config::Command {
                id: config::CommandId::new("rooted").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(now - 100),
        )
        .unwrap();
    drop(writer);
    let live = Arc::new(settings::Live::starting());
    let manager = open().with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let manager = Arc::new(manager);
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let seen = Arc::new(Mutex::new(LocalRootSeen {
        unused: Some(crate::LocalRootReason::Unloaded),
        ..LocalRootSeen::default()
    }));
    state.config = Arc::clone(&manager);
    state.live = live;
    let (sender, asks) = tokio::sync::mpsc::channel(16);
    let asks = Arc::new(Mutex::new(Some(asks)));
    let during: Arc<Mutex<Option<During>>> = Arc::default();
    let usable: Arc<Mutex<Vec<Option<u64>>>> = Arc::default();
    let look = {
        let (seen, during, usable, tries, asks) = (
            Arc::clone(&seen),
            Arc::clone(&during),
            Arc::clone(&usable),
            Arc::clone(&tries),
            Arc::clone(&asks),
        );
        move |_: SystemTime, was: Option<u64>| {
            usable.lock().unwrap().push(was);
            match during.lock().unwrap().take() {
                Some(During::Publish(report)) => tries.store(Arc::new(report)),
                Some(During::Close) => *asks.lock().unwrap() = None,
                None => {}
            }
            seen.lock().unwrap().clone()
        }
    };
    state.secondary_refresh = Some(
        crate::CopyRefresh::new(sender, crate::Published::new(Arc::clone(&tries)))
            .with_local_root(crate::zone_local_root::look_of(look)),
    );
    Rooted {
        _auth: auth,
        own,
        state,
        manager,
        tries,
        seen,
        during,
        usable,
        asks,
    }
}

/// The copy of the root at `serial`: its SOA, its NS, the delegation of `com.` and the address of
/// its server.
fn root_of(serial: u32) -> RootRecords {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         . 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. {serial} 1800 900 604800 86400\n\
         . 518400 IN NS a.root-servers.net.\ncom. 172800 IN NS ns.com.\n\
         ns.com. 172800 IN A 192.0.2.53\n"
    );
    RootRecords::read(root_id(), &text).unwrap().1
}

impl Rooted {
    pub(crate) fn router(&self) -> axum::Router {
        crate::testing::router(self.state.clone(), crate::Door::Socket)
    }

    /// Load the copy of the root at `serial` through the load of the applier, transferred now from
    /// the first source of the local root, with the deadline of a week. The source, as text.
    pub(crate) fn load(&self, serial: u32) -> String {
        let now = now_seconds();
        let from: SocketAddr = *self
            .state
            .live
            .snapshot()
            .local_root
            .as_ref()
            .expect("the revision holds a local root")
            .sources()
            .iter()
            .next()
            .unwrap();
        let copy = root_of(serial);
        let staged = zone_store::secondary_copies::stage(
            &self.own.path().join("state"),
            &root_id(),
            &copy,
            from,
            secs(now),
            secs(now + WEEK),
            zone::copy::CopyMark::Verified {
                scheme: zone::zonemd::Scheme::Simple,
                algorithm: zone::zonemd::HashAlgorithm::Sha384,
            },
        )
        .unwrap();
        let load = config::RootLoad {
            id: root_id(),
            since: self.state.live.local_root().since(),
            digest: copy.digest(),
            records: copy,
            staged,
            from,
            transferred: secs(now),
            transfer: config::CopyTransfer::Whole,
            deadline: Instant::now() + Duration::from_secs(600),
            expire: None,
            holds: Box::new(|| config::AskHolds::Holds),
        };
        self.manager
            .zones()
            .load_root(load, UnixSeconds::new(i64::try_from(now).unwrap()))
            .unwrap();
        from.to_string()
    }

    /// Store `tries` as the report of the task.
    pub(crate) fn report(&self, tries: CopyTries) {
        self.tries.store(Arc::new(tries));
    }

    /// Make the look of the slot say `seen`.
    pub(crate) fn look(&self, seen: LocalRootSeen) {
        *self.seen.lock().unwrap() = seen;
    }

    /// Make `during` happen inside the next look of the slot.
    pub(crate) fn during_look(&self, during: During) {
        *self.during.lock().unwrap() = Some(during);
    }

    /// The token of the use at each look so far.
    pub(crate) fn looks_usable(&self) -> Vec<Option<u64>> {
        self.usable.lock().unwrap().clone()
    }

    /// Close the queue of the asks, as a task that ended leaves it.
    pub(crate) fn close(&mut self) {
        *self.asks.lock().unwrap() = None;
    }

    pub(crate) async fn one(&self) -> Value {
        let (status, _, body) = call(&self.router(), get("/api/zones/root")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// The row of the local root in the list.
    pub(crate) async fn listed(&self) -> Value {
        let (status, _, body) = call(&self.router(), get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
        rows.into_iter()
            .find(|row| row["id"] == "root")
            .expect("the list holds the local root")
    }

    /// Send `method` on `path` with the JSON `body` where there is one, as the caller of the
    /// token of the server, or as the server's own uid on the socket with no credential where
    /// `socket` is set, through `router`. The status and the body as JSON, or `null` for none.
    pub(crate) async fn send_on(
        router: &axum::Router,
        method: &str,
        path: &str,
        body: Option<&Value>,
        socket: bool,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if !socket {
            request = request.header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let mut request = request
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        if socket {
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
        }
        let (status, _, text) = call(router, request).await;
        let value = match text.is_empty() {
            true => Value::Null,
            false => serde_json::from_str(&text).unwrap_or(Value::String(text)),
        };
        (status, value)
    }

    /// [`Rooted::send_on`] through the router of the server.
    pub(crate) async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        Self::send_on(&self.router(), method, path, body, false).await
    }

    /// The handlers of the zone writes alone, on a router with no guard, on the socket: so a test
    /// reaches the check of the role of each handler, which the guard would answer first.
    pub(crate) fn handlers(&self) -> axum::Router {
        use axum::routing::{patch, post};
        axum::Router::new()
            .route("/api/zones", post(crate::zone_changes::create))
            .route(
                "/api/zones/{id}",
                patch(crate::zone_changes::patch).delete(crate::zone_changes::delete),
            )
            .route(
                "/api/zones/{id}/refresh",
                post(crate::zone_refresh::refresh),
            )
            .route(
                "/api/zones/{id}/convert",
                post(crate::zone_convert::convert),
            )
            .route(
                "/api/zones/{id}/convert/check",
                post(crate::zone_convert::check),
            )
            .with_state(self.state.clone())
            .layer(axum::Extension(crate::Door::Socket))
    }

    /// Answer each ask of the refresh with `answer`, on a task of its own, and count the asks:
    /// the id, the `full` and the token of the local root of each.
    pub(crate) fn answer_asks(&mut self, answer: zone::RefreshAsked) -> Arc<Mutex<Vec<Asked>>> {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut asks = self.asks.lock().unwrap().take().expect("the queue is open");
        let counted = Arc::clone(&asked);
        tokio::spawn(async move {
            while let Some(ask) = asks.recv().await {
                counted
                    .lock()
                    .unwrap()
                    .push((ask.zone.clone(), ask.full, ask.root));
                (ask.reply)(answer);
            }
        });
        asked
    }

    /// The asks that the queue holds now, which no task read.
    pub(crate) fn queued(&mut self) -> usize {
        let mut held = self.asks.lock().unwrap();
        let asks = held.as_mut().expect("the queue is open");
        let mut count = 0;
        while asks.try_recv().is_ok() {
            count += 1;
        }
        count
    }

    /// The health report on the socket.
    pub(crate) async fn health(&self) -> Value {
        let request = Request::builder()
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&self.router(), request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }
}

impl Rooted {
    /// Submit `payload` as the command `name`, as an edit of the configuration root makes it.
    pub(crate) fn submit(&self, name: &str, payload: config::Payload) {
        let now = i64::try_from(now_seconds()).unwrap();
        self.manager
            .submit(
                config::Command {
                    id: config::CommandId::new(name).unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload,
                },
                UnixSeconds::new(now),
            )
            .unwrap();
    }

    /// Delete the local root and make it again at the same id, with `meta`, in two revisions.
    pub(crate) fn remake(&self, meta: &str) {
        let path = std::path::PathBuf::from("zones/root/zone.toml");
        self.submit(
            "delete-root",
            config::Payload::DeleteFile { path: path.clone() },
        );
        self.submit(
            "make-root",
            config::Payload::CreateFile {
                path,
                content: meta.to_owned(),
            },
        );
    }
}
