//! `GET /api/info`: what runs, and since when.
//!
//! The binary hands the API what only the binary knows, as one [`Process`] at the start. The
//! version is read there, because `CARGO_PKG_VERSION` here is the version of this library.

use crate::guard::Needs;
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use crate::problem::Problem;
use crate::{ApiState, auth};

mod update;

pub use update::{
    Epoch, Found, Latest, Outcome, Stale, Update, UpdateReason, UpdateSlot, UpdateState,
};

/// When the process started, by the wall clock and by the monotonic clock.
///
/// Two clocks, because the wall clock can move after the start. `started_at` is the wall clock,
/// and the uptime counts on the monotonic one.
#[derive(Debug, Clone, Copy)]
pub struct Started {
    wall: SystemTime,
    monotonic: Instant,
}

impl Started {
    /// The start, as both clocks read it now.
    pub fn now() -> Self {
        Self::at(SystemTime::now(), Instant::now())
    }

    /// A start at the two readings given.
    pub fn at(wall: SystemTime, monotonic: Instant) -> Self {
        Self { wall, monotonic }
    }

    /// The seconds from the start to `now`, by the monotonic clock.
    pub(crate) fn uptime(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.monotonic).as_secs()
    }
}

/// What the binary knows about itself, handed to the API once at the start.
#[derive(Debug, Clone)]
pub struct Process {
    /// The version that the binary names: the version of its `Cargo.toml`.
    pub version: &'static str,
    /// The commit of the build, where the build knew it.
    pub build: Option<&'static str>,
    /// When the process started.
    pub started: Started,
    /// The host name of the machine, read once at the start, where it fits the rule of `name` in
    /// `node.toml` ([`settings::node::is_node_name`]).
    pub host_name: Option<String>,
    /// The slot that the update check of the binary writes, and `None` where nothing runs one.
    pub update: Option<Arc<UpdateSlot>>,
}

impl Process {
    /// The answer of `GET /api/info` at `now`, a reading of the monotonic clock, for the running
    /// `node.toml` of the snapshot that the reader loaded, whose settings of `waits_for_restart`
    /// wait for a restart.
    ///
    /// `update` follows `update_check` of that `node`, and then what the slot holds now. The reader
    /// loads the snapshot first and the slot second. A commit that turns the check off clears the
    /// slot before the pointer of the snapshot moves, so a reader between the two shows `waiting`
    /// for that moment, and never a report of a check that is off.
    pub fn info(
        &self,
        now: Instant,
        node: &settings::Node,
        waits_for_restart: Vec<String>,
    ) -> Info {
        Info {
            version: self.version.to_string(),
            build: self.build.map(str::to_string),
            contract: crate::routes::CONTRACT_VERSION.to_string(),
            started_at: UnixSeconds::of(self.started.wall),
            uptime_seconds: self.started.uptime(now),
            node: node
                .name()
                .or(self.host_name.as_deref())
                .map(str::to_string),
            waits_for_restart,
            update: self
                .update
                .as_ref()
                .and_then(|slot| slot.update(node.update_check())),
        }
    }
}

/// What runs: the version of the binary and of the API, the build, and since when.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Info {
    /// The version of the binary, such as `0.1.0` or the pre-release `0.1.0-alpha.1`. A release
    /// tag is `v` and this version.
    pub version: String,
    /// The commit of the build, absent where the build did not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// The version of the API, the same as `info.version` of the OpenAPI document.
    pub contract: String,
    /// The wall clock at the start of the process, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub started_at: UnixSeconds,
    /// The seconds since the start, by the monotonic clock. A move of the wall clock leaves it
    /// alone.
    pub uptime_seconds: u64,
    /// The name of the node: `name` of `node.toml`, or else the host name of the machine. Absent
    /// with neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The settings of the running revision whose change waits for a restart, in the order of the
    /// rules of `node.toml`, then of `server.toml`: `retention_days`, `retention_mib` and
    /// `stats_retention_days` where the value differs from the one that the start handed the query
    /// log, also where the log did not open. Absent while none waits.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for_restart: Vec<String>,
    /// What the update check found. Present only while `update_check` of `node.toml` is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<Update>,
}

/// What runs, and since when.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `node`. Not open, because the version and the build tell an attacker which known
/// defects apply. The socket proves nobody here, as for `GET /api/session`. A viewer also reads
/// `update`, by choice, so a viewer of the console learns of a release too.
#[utoipa::path(
    get,
    path = "/api/info",
    tag = "health",
    responses(
        (status = 200, body = Info, description = "What runs. `version` is the version of the binary, such as `0.1.0` or the pre-release `0.1.0-alpha.1`. `build` is absent where the build did not know its commit. `node` is `name` of `node.toml`, or the host name of the machine, and absent with neither. `waits_for_restart` names the settings whose change waits for a restart: those of `node.toml`, then the three of the retention where the saved value differs from the one that the start handed the query log, also where the log did not open. It is absent while none waits. `update` is what the update check found, present only while `update_check` is on: `waiting` before the first check, `ok` after a good one, and `failed` with its `reason` after a failure, which keeps `latest`, `url`, `prerelease`, `newer` and `good_at` of the last good check. `checked_at` and `good_at` are seconds since 1970", examples(
            ("off" = (summary = "The update check is off, so `update` is absent", value = json!({"version": "0.1.0", "build": "c1847881", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 3600, "node": "dns1", "waits_for_restart": ["udp_workers"]}))),
            ("waiting" = (summary = "The update check is on, and no check has ended yet", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 60, "update": {"state": "waiting"}}))),
            ("ok_none" = (summary = "A good check that found no release", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 3600, "update": {"state": "ok", "checked_at": 1789137716, "newer": false}}))),
            ("ok_newer" = (summary = "A good check that found a newer release", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 3600, "update": {"state": "ok", "checked_at": 1789137716, "latest": "1.2.0", "url": "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0", "prerelease": false, "newer": true}}))),
            ("failed_first" = (summary = "A failure, with no good check yet", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 3600, "update": {"state": "failed", "checked_at": 1789137716, "reason": "connect"}}))),
            ("failed_none" = (summary = "A failure after a good check that found no release", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 90000, "update": {"state": "failed", "checked_at": 1789224116, "good_at": 1789137716, "newer": false, "reason": "limit"}}))),
            ("failed_newer" = (summary = "A failure after a good check that found a newer release, which it keeps", value = json!({"version": "0.1.0", "contract": crate::routes::CONTRACT_VERSION, "started_at": 1789137416, "uptime_seconds": 90000, "update": {"state": "failed", "checked_at": 1789224116, "good_at": 1789137716, "latest": "1.3.0-rc.1", "url": "https://github.com/bitcldr/tadoru/releases/tag/v1.3.0-rc.1", "prerelease": true, "newer": true, "reason": "timeout"}}))),
        )),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing handed the API what runs, as in an API mounted without the server behind it"),
    ),
)]
pub(crate) async fn read(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Node),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let Some(process) = state.info.as_deref() else {
        return Problem::unavailable("nothing handed the API what runs").into_response();
    };
    #[cfg(test)]
    tests::at(tests::Point::BeforeSnapshot);
    // The running snapshot at each read, so a new `name` applies with no restart. The snapshot
    // first, and the slot of the update check after it, in `Process::info`.
    let snapshot = state.live.snapshot();
    #[cfg(test)]
    tests::at(tests::Point::AfterSnapshot);
    let waiting = waits_for_restart(&state, &snapshot.node, &snapshot.server);
    Json(process.info(Instant::now(), &snapshot.node, waiting)).into_response()
}

/// The settings of `node` and `server` whose change waits for a restart, against what the process
/// serves: those of `node.toml` in the order of its rules, then those of the retention of the
/// query log. Empty where nothing handed the API what it serves, as in a state built by hand.
pub(crate) fn waits_for_restart(
    state: &ApiState,
    node: &settings::Node,
    server: &settings::Server,
) -> Vec<String> {
    let mut waiting = crate::routes::waits_for_restart(state, node);
    if let Some(serving) = &state.serving {
        waiting.extend(
            server
                .waits_for_restart(&serving.load())
                .into_iter()
                .map(str::to_string),
        );
    }
    waiting
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "info/restart_tests.rs"]
mod restart_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::*;

    mod field;

    /// Where the read handler calls [`at`]: around its load of the snapshot, before
    /// [`Process::info`] reads the slot of the update check.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Point {
        BeforeSnapshot,
        AfterSnapshot,
    }

    /// What a test runs at each [`Point`] of a read.
    type Hook = Box<dyn FnMut(Point)>;

    thread_local! {
        /// What a test runs at each [`Point`] of a read on this thread.
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// The hook of the read handler at `point`.
    pub(super) fn at(point: Point) {
        let hook = HOOK.take();
        if let Some(mut hook) = hook {
            hook(point);
            HOOK.set(Some(hook));
        }
    }

    /// Run `hook` at each [`Point`] of the reads of this thread, until [`unhook`].
    fn hook(hook: impl FnMut(Point) + 'static) {
        HOOK.set(Some(Box::new(hook)));
    }

    fn unhook() {
        HOOK.set(None);
    }

    /// A start at 1789137416 by the wall clock, an hour ago by the monotonic one.
    fn an_hour_ago() -> Process {
        Process {
            version: "0.1.0",
            build: Some("c1847881"),
            started: Started::at(
                UNIX_EPOCH + Duration::from_secs(1_789_137_416),
                Instant::now()
                    .checked_sub(Duration::from_secs(3600))
                    .expect("this clock reads an hour back"),
            ),
            host_name: None,
            update: None,
        }
    }

    async fn ask(
        state: ApiState,
        door: crate::Door,
        credential: Option<String>,
    ) -> (StatusCode, serde_json::Value) {
        let router = crate::testing::router(state, door);
        let mut request = Request::builder().uri("/api/info");
        if let Some(credential) = credential {
            request = request.header("authorization", credential);
        }
        let mut request = request.body(Body::empty()).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// A viewer reads what runs, on every door. The uptime is the hour of the monotonic clock,
    /// and not the months between the wall clock of the start and now.
    #[tokio::test]
    async fn a_reader_gets_what_runs() {
        let (_dir, mut state, _manager, token) =
            crate::testing::served_as(tadoru_core::Role::Viewer);
        state.info = Some(Arc::new(an_hour_ago()));
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let (status, body) = ask(state.clone(), door, Some(format!("Bearer {token}"))).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {body}");
            assert_eq!(body["version"], "0.1.0", "{body}");
            assert_eq!(body["build"], "c1847881", "{body}");
            assert_eq!(body["contract"], crate::routes::CONTRACT_VERSION, "{body}");
            assert_eq!(body["started_at"], 1_789_137_416_i64, "{body}");
            let uptime = body["uptime_seconds"].as_u64().unwrap();
            assert!((3600..3660).contains(&uptime), "{body}");
        }
    }

    /// `node` is `name` of the running `node.toml` at each read, so a new name applies with no
    /// restart. Without one it is the host name of the start, and with neither it is absent.
    #[tokio::test]
    async fn the_node_follows_the_file_and_then_the_host_name() {
        let (_dir, mut state, _manager, token) =
            crate::testing::served_as(tadoru_core::Role::Viewer);
        let bearer = || Some(format!("Bearer {token}"));
        let publish = |name: Option<&str>| {
            let mut snapshot = (*state.live.snapshot()).clone();
            let raw = settings::raw::Node {
                name: name.map(str::to_owned),
                ..settings::raw::Node::default()
            };
            snapshot.node =
                settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            snapshot.revision = tadoru_core::Revision::new(snapshot.revision.value() + 1);
            state.live.publish(snapshot);
        };

        state.info = Some(Arc::new(Process {
            host_name: Some("host-a".to_owned()),
            ..an_hour_ago()
        }));
        let (status, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["node"], "host-a", "{body}");

        publish(Some("dns1"));
        let (_, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(body["node"], "dns1", "{body}");

        publish(None);
        let (_, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(body["node"], "host-a", "{body}");

        state.info = Some(Arc::new(an_hour_ago()));
        let (status, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("node").is_none(), "{body}");
    }

    /// A build that did not know its commit says nothing about it.
    #[test]
    fn no_commit_is_no_build() {
        let process = Process {
            build: None,
            ..an_hour_ago()
        };
        let later = process.started.monotonic + Duration::from_secs(90);
        let answer =
            serde_json::to_value(process.info(later, &settings::Node::default(), Vec::new()))
                .unwrap();
        assert!(answer.get("build").is_none(), "{answer}");
        assert_eq!(answer["uptime_seconds"], 90, "{answer}");
    }

    /// No credential is a 401, before the 503 of a state with nothing in it. The socket proves
    /// nobody here, and the control shows that it proves somebody for a read of the settings.
    #[tokio::test]
    async fn no_credential_and_the_socket_are_refused() {
        let (_dir, mut state, _manager, _token) = crate::testing::served();
        for info in [Some(Arc::new(an_hour_ago())), None] {
            state.info = info;
            for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
                let (status, body) = ask(state.clone(), door, None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
            }
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder()
            .uri("/api/server")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let answer = router.oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
    }

    /// A state built by hand has no `Process`, and the route says that part is not running.
    #[tokio::test]
    async fn no_process_is_unavailable() {
        let (_dir, state, _manager, token) = crate::testing::served_as(tadoru_core::Role::Viewer);
        assert!(state.info.is_none());
        let (status, body) = ask(state, crate::Door::Api, Some(format!("Bearer {token}"))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["type"], "/problems/unavailable", "{body}");
    }
}
