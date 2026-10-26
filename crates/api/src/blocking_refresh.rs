//! `POST /api/blocking/refresh`: one pass over every blocklist source, now
//! (`10-web-console/05-blocking-and-clients.md`).
//!
//! The run holds the pass guard from its first source to its last, so the timer cannot start a
//! sweep in the middle of it. The run itself is `blocklist_sources::Refresher::all`. This module
//! asks for it, bounds the wait, and turns what it did into an answer.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use blocklist_sources::{RefreshedAll, SourceRefresh, SourceRefreshed};
use serde::Serialize;

use crate::problem::Problem;
use crate::routes::{LastAttempt, SourceReport, last_attempt_of, now_seconds, report_of};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// What a refresh of every source did, source by source, in the order of `blocking.toml`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RefreshAll {
    /// One entry for each source that the running configuration named when the run started. A
    /// source that the configuration gained during the run is not here: the pass on the timer reads
    /// it after the run.
    pub sources: Vec<SourceRun>,
}

/// What the run did with one source.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SourceRun {
    /// The id, as the configuration named it when the run started.
    pub id: String,
    /// What its pass did.
    pub outcome: SourceRunOutcome,
    /// The record that this run's pass over the source wrote, for `ran` alone. A source that could
    /// not be read is `ran` too, and this says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<LastAttempt>,
    /// The row of `GET /api/blocking/sources` when the answer was built, where the running
    /// configuration still names the source. A pass on the timer that ran after the run can already
    /// show in it. Absent for `removed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<SourceReport>,
}

/// What the pass of one source did, inside a refresh of every source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SourceRunOutcome {
    /// The pass ran, and `attempt` is its record.
    Ran,
    /// The address, the compile settings or the numbers of the source changed while its pass ran,
    /// so nothing was kept for it. The pass on the timer reads it under the new settings.
    Superseded,
    /// The running configuration no longer names the source.
    Removed,
}

/// Read every source now, one after the other, whatever their intervals say.
///
/// One pass at a time, so a refresh asked for while any other pass runs is refused rather than
/// queued (ADR-031). It takes no credential from the socket's own uid, because no command of the
/// command line asks for it (ADR-093).
#[utoipa::path(
    post,
    path = "/api/blocking/refresh",
    tag = "blocking",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = RefreshAll, description = "The run went over every source, and this is what each pass did", example = json!({"sources": [{"id": "hagezi-pro", "outcome": "ran", "attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480, "stored": true}, "report": {"id": "hagezi-pro", "origin": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "state": "ok", "interval_minutes": 480, "last_attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480, "stored": true}}}, {"id": "old-list", "outcome": "removed"}]})),
        (status = 202, body = Problem, content_type = "application/problem+json", description = "The run is taking longer than this request waits (`pass-running`). This request started it, and it carries on"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A pass is already running, so this request started nothing (`pass-running`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "A pass inside the run panicked (`pass-failed`). The sources before it keep what their passes did"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing keeps the lists current, so there is nothing to refresh (`blocking-not-running`)"),
    ),
)]
pub(crate) async fn refresh_all(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, client, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let running = state.blocking.as_ref().and_then(|blocking| {
        let refresher = blocking.refresher.as_ref()?;
        blocking.refreshing().then_some((blocking, refresher))
    });
    let Some((blocking, refresher)) = running else {
        return Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "blocking-not-running",
            "nothing keeps the blocklists current",
            "no task is fetching the sources, so a refresh here would be the only one that ever ran",
        )
        .into_response();
    };
    tracing::info!(
        actor = caller.id.as_str(),
        "an operator asked for every blocklist source to be read now"
    );

    // Bounded for the reason the refresh of one source is: the layer above cuts the request at
    // thirty seconds with an empty body. Past the bound the run carries on in its own task.
    let Ok(ran) = tokio::time::timeout(WRITE_TIMEOUT, refresher.all()).await else {
        return Problem::new(
            StatusCode::ACCEPTED,
            "pass-running",
            "the run is still running",
            "the run over every source is taking longer than this request waits. This request \
             started it, and it carries on. GET /api/blocking/sources says what each source did.",
        )
        .into_response();
    };
    let sources = match ran {
        RefreshedAll::Ran(sources) => sources,
        RefreshedAll::Busy => {
            return Problem::new(
                StatusCode::CONFLICT,
                "pass-running",
                "a pass over the sources is running",
                "one pass runs at a time: the one on the timer, a refresh of one source, an accept, \
                 or another refresh of every source. This request started nothing, so ask again \
                 when that pass is done.",
            )
            .into_response();
        }
        RefreshedAll::Failed => {
            return Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "pass-failed",
                "the run over the sources ended without an answer",
                "a pass inside it panicked, and the log says what. The sources before that one keep \
                 what their passes did, and GET /api/blocking/sources shows what each source serves \
                 now. The rest were not read in this run. The pass on the timer goes on as before.",
            )
            .into_response();
        }
    };
    let snapshot = state.live.snapshot();
    let answer = answered(
        sources,
        &snapshot.blocking,
        &blocking.held.load(),
        &blocking.records.load(),
    );
    drop(snapshot);
    // No entity tag, as for the list of the sources (ADR-099).
    Json(answer).into_response()
}

/// The answer of a run, with each row read from one snapshot after it.
///
/// `attempt` comes from the run itself and never from a store, so it is this run's record whatever
/// a later pass wrote. `report` is the row now.
fn answered(
    sources: Vec<SourceRefresh>,
    blocking: &config::blocking::Blocking,
    held: &blocklist::Sources,
    records: &blocklist::record::Records,
) -> RefreshAll {
    let row = |id: &blocklist::SourceId| {
        blocking
            .sources()
            .iter()
            .find(|source| source.id() == id)
            .map(|source| report_of(source, held, records))
    };
    let sources = sources
        .into_iter()
        .map(|run| {
            let (outcome, attempt, report) = match &run.outcome {
                SourceRefreshed::Ran(attempt) => (
                    SourceRunOutcome::Ran,
                    Some(last_attempt_of(attempt)),
                    row(&run.id),
                ),
                SourceRefreshed::Superseded => (SourceRunOutcome::Superseded, None, row(&run.id)),
                // Never a row, even where a later revision named the id again: the outcome and the
                // row would disagree.
                SourceRefreshed::Removed => (SourceRunOutcome::Removed, None, None),
            };
            SourceRun {
                id: String::from(run.id.as_str()),
                outcome,
                attempt,
                report,
            }
        })
        .collect();
    RefreshAll { sources }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Request;
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    use super::*;

    /// Two sources that read files of the config root: `a` has a list of 200 names, and `b` names
    /// a file that is not there.
    const FILE: &str = "[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n\n\
                        [[source]]\nid = \"b\"\npath = \"blocklists/b.txt\"\n";

    /// The state of a running server whose blocklists a real `Refresher` keeps, with the guard of
    /// its passes.
    fn refreshing(
        state: &mut ApiState,
        manager: &config::ConfigManager,
    ) -> Arc<blocklist_sources::Passing> {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("lists").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("blocking.toml"),
                        content: String::from(FILE),
                    },
                },
                200,
            )
            .unwrap();
        // After the change, which writes the config root out again.
        let lists = manager.roots().config.path.join("blocklists");
        std::fs::create_dir_all(&lists).unwrap();
        let names: String = (0..200).map(|at| format!("a{at}.example.com\n")).collect();
        std::fs::write(lists.join("a.txt"), names).unwrap();
        let passing = Arc::new(blocklist_sources::Passing::new());
        let held = Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
        let records = Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::record::Records::new(),
        ));
        let refresher = blocklist_sources::Refresher::new(
            Arc::clone(&state.live),
            manager.roots().clone(),
            None,
            Arc::clone(&held),
            Arc::clone(&records),
            Arc::clone(&passing),
        );
        state.blocking = Some(crate::Blocking {
            held,
            records,
            refreshing: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: Some(Arc::new(refresher)),
        });
        passing
    }

    /// The status, the entity tag and the body of one request with the bearer token of the test.
    async fn ask(
        router: &axum::Router,
        method: &str,
        path: &str,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let tag = response
            .headers()
            .get("etag")
            .map(|tag| tag.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, tag, serde_json::from_slice(&bytes).unwrap())
    }

    /// Each source answers with the record of its own pass in this run, in the order of the file,
    /// and a source that could not be read is `ran` with the reason.
    #[tokio::test]
    async fn a_refresh_of_every_source_answers_each_with_its_own_pass() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        refreshing(&mut state, &manager);
        let router = crate::testing::router(state, crate::Door::Api);

        let (_, _, before) = ask(&router, "GET", "/api/blocking/sources").await;
        assert!(before[0].get("last_attempt").is_none(), "{before}");
        assert!(before[1].get("last_attempt").is_none(), "{before}");

        let started = now_seconds();
        let (status, tag, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(tag, None, "the rows move with no new revision");
        let runs = &body["sources"];
        assert_eq!(runs.as_array().unwrap().len(), 2, "{body}");
        assert_eq!(runs[0]["id"], "a");
        assert_eq!(runs[0]["outcome"], "ran");
        assert_eq!(runs[0]["attempt"]["state"], "read", "{body}");
        assert_eq!(runs[0]["report"]["state"], "ok");
        assert_eq!(runs[1]["id"], "b");
        assert_eq!(runs[1]["outcome"], "ran");
        assert_eq!(runs[1]["attempt"]["state"], "unreachable");
        assert!(runs[1]["attempt"]["problem"].is_string(), "{body}");
        assert_eq!(runs[1]["report"]["state"], "empty");

        let (_, _, after) = ask(&router, "GET", "/api/blocking/sources").await;
        for at in 0..2 {
            let ran = runs[at]["attempt"]["at"].as_i64().unwrap();
            assert!(ran >= started, "{body}");
            assert_eq!(after[at]["last_attempt"]["at"], ran, "{after}");
        }
    }

    /// A pass that runs already refuses the run, a stopped task answers before the guard is asked,
    /// and the run goes once the pass is free.
    #[tokio::test]
    async fn a_refresh_of_every_source_is_refused_while_a_pass_runs() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        let passing = refreshing(&mut state, &manager);
        let blocking = state.blocking.clone().unwrap();
        let router = crate::testing::router(state, crate::Door::Api);

        let held = passing.try_hold().unwrap();
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["type"], "/problems/pass-running");
        assert!(blocking.records.load().is_empty(), "nothing ran");

        let stopped = std::sync::atomic::Ordering::Relaxed;
        blocking.refreshing.store(false, stopped);
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["type"], "/problems/blocking-not-running");

        blocking.refreshing.store(true, stopped);
        drop(held);
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A viewer is refused by the guard and by the handler behind it, so is a caller with no
    /// credential, and an operator with nothing keeping the lists is told so.
    #[tokio::test]
    async fn a_refresh_of_every_source_needs_a_writer_and_a_running_task() {
        let (_dir, mut state, manager, _token) = crate::testing::served_as(Role::Viewer);
        refreshing(&mut state, &manager);
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (status, _, _) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        headers.insert("authorization", bearer.parse().unwrap());
        let answer = refresh_all(State(state.clone()), headers, crate::guard::Client(None)).await;
        assert_eq!(
            answer.status(),
            StatusCode::FORBIDDEN,
            "the handler's own check"
        );
        // And no word from the socket's own uid: the handler reads no credential but a presented one.
        let answer = refresh_all(State(state), HeaderMap::new(), crate::guard::Client(None)).await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);

        let (_dir, mut state, manager, _token) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "no blocking: {body}"
        );
        refreshing(&mut state, &manager);
        if let Some(blocking) = state.blocking.as_mut() {
            blocking.refresher = None;
        }
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "no refresher: {body}"
        );
    }

    /// On the socket, no credential is refused and an operator's token is not. A session without
    /// its forgery token is refused by the handler itself.
    #[tokio::test]
    async fn on_the_socket_a_refresh_of_every_source_needs_a_credential() {
        let (_dir, mut state, manager, _token) = crate::testing::served_as(Role::Operator);
        refreshing(&mut state, &manager);
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        for (token, wanted) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(crate::testing::TOKEN), StatusCode::OK),
        ] {
            let mut request = Request::builder()
                .method("POST")
                .uri("/api/blocking/refresh");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let mut request = request.body(Body::empty()).unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let answer = router.clone().oneshot(request).await.unwrap();
            assert_eq!(answer.status(), wanted, "{token:?}");
        }

        let now = now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let session = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: tester.id.clone(),
            csrf: String::from("the-forgery-token"),
            created_at: now,
            expires_at: now + 600,
        };
        let verifier = tester.verifier.clone().unwrap();
        assert!(state.auth.start_session(&session, &verifier).unwrap());
        let mut headers = HeaderMap::new();
        let cookie = format!("tadoru_session={}", whole.expose());
        headers.insert("cookie", cookie.parse().unwrap());
        let answer = refresh_all(State(state), headers, crate::guard::Client(None)).await;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    }
}
