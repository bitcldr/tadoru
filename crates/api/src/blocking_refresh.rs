//! `POST /api/blocking/refresh`: one pass over every blocklist source, now.
//!
//! The run holds the pass guard from its first source to its last, so the timer cannot start a
//! sweep in the middle of it. The run itself is `blocklist_sources::Refresher::all`. This module
//! asks for it, bounds the wait, and turns what it did into an answer.

use std::sync::Arc;

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use blocklist_sources::{RefreshedAll, SourceRefresh, SourceRefreshed};
use serde::Serialize;
use tadoru_core::rights::Section;

use crate::problem::Problem;
use crate::routes::{LastAttempt, Sees, SourceReport, last_attempt_of, now_seconds, report_of};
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
/// queued. It takes no credential from the socket's own uid, because no command of the
/// command line asks for it.
#[utoipa::path(
    post,
    path = "/api/blocking/refresh",
    tag = "blocking",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = RefreshAll, description = "The run went over every source, and this is what each pass did", example = json!({"sources": [{"id": "hagezi-pro", "outcome": "ran", "attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480, "stored": true}, "report": {"id": "hagezi-pro", "origin": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "action": "block", "uploaded": false, "state": "ok", "interval_minutes": 480, "next_at": 1789166216, "last_attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480, "stored": true}}}, {"id": "old-list", "outcome": "removed"}]})),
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
    let caller = match auth::writer(
        &state,
        &headers,
        client,
        Needs::modify(Section::Blocking),
        now_seconds,
    )
    .await
    {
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

    let begun = match acts::begin(&state, &caller.acting, What::RefreshLists).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    let run = begun.run(
        {
            let refresher = Arc::clone(refresher);
            async move { refresher.all().await }
        },
        |ran| match ran {
            RefreshedAll::Ran(_) => Ended::Done,
            RefreshedAll::Busy => Ended::Failed("pass-running"),
            // It panicked, and the sources before that one can be read.
            RefreshedAll::Failed => Ended::Unknown,
        },
    );

    // Bounded for the reason the refresh of one source is: the layer above cuts the request at
    // thirty seconds with an empty body. Past the bound the run carries on in its own task.
    let Ok(ran) = tokio::time::timeout(WRITE_TIMEOUT, run).await else {
        return Problem::new(
            StatusCode::ACCEPTED,
            "pass-running",
            "the run is still running",
            "the run over every source is taking longer than this request waits. This request \
             started it, and it carries on. GET /api/blocking/sources says what each source did.",
        )
        .into_response();
    };
    let sources = match ran.unwrap_or(RefreshedAll::Failed) {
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
        &blocking.next_reads(),
        Sees::of(&caller),
    );
    drop(snapshot);
    // No entity tag, as for the list of the sources.
    Json(answer).into_response()
}

/// The answer of a run, with each row read from one snapshot after it.
///
/// `attempt` comes from the run itself and never from a store, so it is this run's record whatever
/// a later pass wrote. `report` is the row now, with the next read of the timer, which the run did
/// not move.
fn answered(
    sources: Vec<SourceRefresh>,
    blocking: &settings::blocking::Blocking,
    held: &blocklist::Sources,
    records: &blocklist::record::Records,
    next: &blocklist_sources::NextReads,
    sees: Sees,
) -> RefreshAll {
    let row = |id: &blocklist::SourceId| {
        blocking
            .sources()
            .iter()
            .find(|source| source.id() == id)
            .map(|source| report_of(source, held, records, next.next_at(source, blocking), sees))
    };
    let sources = sources
        .into_iter()
        .map(|run| {
            let (outcome, attempt, report) = match &run.outcome {
                SourceRefreshed::Ran(attempt) => (
                    SourceRunOutcome::Ran,
                    Some(last_attempt_of(attempt, sees)),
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
pub(crate) mod tests {
    use std::sync::Arc;
    use tadoru_core::UnixSeconds;

    use axum::body::Body;
    use axum::http::Request;
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    use super::*;

    /// Two sources that read files of the config root: `a` has a list of 200 names, and `b` names
    /// a file that is not there.
    const FILE: &str = "[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n\n\
                        [[source]]\nid = \"b\"\npath = \"blocklists/b.txt\"\n";

    /// A revision whose `blocking.toml` is `text`, which holds the list of `a` too, as
    /// `blocklists/a.txt` and `blocklists/a2.txt`. A pass reads a list file from the revision.
    fn lists(manager: &config::ConfigManager, id: &str, text: &str) {
        let running = manager.generations().current().unwrap().unwrap();
        let names: String = (0..200).map(|at| format!("a{at}.example.com\n")).collect();
        let mut payloads = vec![config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("blocking.toml"),
            content: String::from(text),
        }];
        for file in ["blocklists/a.txt", "blocklists/a2.txt"] {
            let path = std::path::PathBuf::from(file);
            if manager.file_of(running, &path).unwrap().is_none() {
                let content = names.clone();
                payloads.push(config::Payload::CreateFile { path, content });
            }
        }
        let id = config::CommandId::new(id).unwrap();
        let origin = tadoru_core::ChangeOrigin::Filesystem;
        let command = config::Command {
            id,
            origin,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(payloads),
        };
        manager.submit(command, UnixSeconds::new(200)).unwrap();
    }

    /// The state of a running server whose blocklists a real `Refresher` keeps, with the guard of
    /// its passes.
    pub(crate) fn refreshing(
        state: &mut ApiState,
        manager: &config::ConfigManager,
    ) -> Arc<blocklist_sources::Passing> {
        refreshing_with(state, manager, FILE, None)
    }

    /// The same, with `text` as `blocking.toml` and `fetcher` for the sources with a URL.
    fn refreshing_with(
        state: &mut ApiState,
        manager: &config::ConfigManager,
        text: &str,
        fetcher: Option<blocklist_sources::Fetcher>,
    ) -> Arc<blocklist_sources::Passing> {
        lists(manager, "lists", text);
        let passing = Arc::new(blocklist_sources::Passing::new());
        let held = Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
        let records = Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::record::Records::new(),
        ));
        let refresher = blocklist_sources::Refresher::new(
            Arc::clone(&state.live),
            Arc::clone(&state.config),
            fetcher,
            Arc::clone(&held),
            Arc::clone(&records),
            Arc::clone(&passing),
            blocklist_sources::Password::default(),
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
        let answer = refresh_all(
            State(state.clone()),
            headers,
            crate::guard::Client(None, None, false),
        )
        .await;
        assert_eq!(
            answer.status(),
            StatusCode::FORBIDDEN,
            "the handler's own check"
        );
        // And no word from the socket's own uid: the handler reads no credential but a presented one.
        let answer = refresh_all(
            State(state),
            HeaderMap::new(),
            crate::guard::Client(None, None, false),
        )
        .await;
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
            created_at: UnixSeconds::new(now),
            expires_at: UnixSeconds::new(now + 600),
        };
        assert!(
            state
                .auth
                .start_session(
                    &session,
                    &state.auth.account(&session.account).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
        );
        let mut headers = HeaderMap::new();
        let cookie = format!("tadoru_session={}", whole.expose());
        headers.insert("cookie", cookie.parse().unwrap());
        let answer = refresh_all(
            State(state),
            headers,
            crate::guard::Client(None, None, false),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    }

    /// `wait`, or a failure after 30 seconds, so a regression fails rather than hangs.
    #[cfg(debug_assertions)]
    async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
        let bound = std::time::Duration::from_secs(30);
        tokio::time::timeout(bound, wait)
            .await
            .expect("waited 30 seconds")
    }

    /// The id of a source of [`FILE`].
    #[cfg(debug_assertions)]
    fn id(name: &str) -> blocklist::SourceId {
        blocklist::SourceId::new(name).unwrap()
    }

    /// A panic in the pass over `b` answers 500. `a` keeps what its pass did, the pass is free,
    /// and the timer still sweeps, `b` included.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_run_that_panics_answers_500_and_keeps_the_sources_before_it() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        let passing = refreshing(&mut state, &manager);
        let blocking = state.blocking.clone().unwrap();
        let refresher = blocking.refresher.clone().unwrap();
        refresher.panic_at(id("b"));
        let router = crate::testing::router(state, crate::Door::Api);

        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["type"], "/problems/pass-failed");
        let (_, _, list) = ask(&router, "GET", "/api/blocking/sources").await;
        assert_eq!(list[0]["state"], "ok", "{list}");
        assert!(list[1].get("last_attempt").is_none(), "{list}");
        assert!(passing.try_hold().is_some(), "the pass is free");

        let timer = tokio::spawn(blocklist_sources::keep_current(
            refresher,
            std::collections::BTreeMap::new(),
        ));
        for _ in 0..500 {
            if blocking.records.load().contains_key(&id("b")) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(blocking.records.load().contains_key(&id("b")), "no sweep");
        assert!(!timer.is_finished(), "the timer runs");
        timer.abort();
    }

    /// A run past the wait answers 202 and keeps the pass: a second request is 409 until the run
    /// ends, and 200 after it. The clock is paused, so the wait costs no time.
    #[cfg(debug_assertions)]
    #[tokio::test(start_paused = true)]
    async fn a_run_past_the_wait_answers_202_and_holds_the_pass_until_it_ends() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        let passing = refreshing(&mut state, &manager);
        let refresher = state.blocking.clone().unwrap().refresher.unwrap();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        refresher.wait_at(id("a"), Arc::clone(&entered), Arc::clone(&gate));
        let router = crate::testing::router(state, crate::Door::Api);

        let started = tokio::time::Instant::now();
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["type"], "/problems/pass-running");
        let waited = started.elapsed();
        assert!(waited >= WRITE_TIMEOUT, "{waited:?}");
        assert!(waited < std::time::Duration::from_secs(30), "{waited:?}");
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");

        gate.add_permits(1);
        drop(within(passing.hold()).await);
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A revision that lands while `a` is read moves `a` and drops `b`: `a` is `superseded` with
    /// its row and no record, and `b` is `removed` with neither.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_revision_during_the_run_answers_superseded_and_removed() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        refreshing(&mut state, &manager);
        let refresher = state.blocking.clone().unwrap().refresher.unwrap();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        refresher.wait_at(id("a"), Arc::clone(&entered), Arc::clone(&gate));
        let router = crate::testing::router(state, crate::Door::Api);

        let asked = router.clone();
        let run = tokio::spawn(async move { ask(&asked, "POST", "/api/blocking/refresh").await });
        within(entered.acquire()).await.unwrap().forget();
        let moved = "[[source]]\nid = \"a\"\npath = \"blocklists/a2.txt\"\n";
        lists(&manager, "moved", moved);
        gate.add_permits(1);
        let (status, _, body) = within(run).await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        let runs = &body["sources"];
        assert_eq!(runs[0]["outcome"], "superseded", "{body}");
        assert!(runs[0].get("attempt").is_none(), "{body}");
        assert_eq!(runs[0]["report"]["origin"], "blocklists/a2.txt", "{body}");
        assert_eq!(runs[1]["outcome"], "removed", "{body}");
        assert!(runs[1].get("report").is_none(), "{body}");
    }

    /// A source that a revision drops during its own pass is `removed`, with no row and no record,
    /// and the run goes on with the next source.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_source_dropped_during_its_own_pass_is_removed() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        refreshing(&mut state, &manager);
        let refresher = state.blocking.clone().unwrap().refresher.unwrap();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        refresher.wait_at(id("a"), Arc::clone(&entered), Arc::clone(&gate));
        let router = crate::testing::router(state, crate::Door::Api);

        let asked = router.clone();
        let run = tokio::spawn(async move { ask(&asked, "POST", "/api/blocking/refresh").await });
        within(entered.acquire()).await.unwrap().forget();
        let kept = "[[source]]\nid = \"b\"\npath = \"blocklists/b.txt\"\n";
        lists(&manager, "dropped", kept);
        gate.add_permits(1);
        let (status, _, body) = within(run).await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        let runs = &body["sources"];
        assert_eq!(runs[0]["outcome"], "removed", "{body}");
        assert!(runs[0].get("report").is_none(), "{body}");
        assert!(runs[0].get("attempt").is_none(), "{body}");
        assert_eq!(runs[1]["outcome"], "ran", "{body}");
    }

    /// `next_at` in the rows. None before the first sweep. While the sweep is held before `down`,
    /// `a` gives its interval within the jitter. Then `down`, whose host refuses the connection,
    /// gives the half minute of the retry. The `report` of a refresh of every source, the answer
    /// of a refresh of one source and the list after both give the same numbers within a second,
    /// because they move no deadline. Break: publish no deadline as the sweep sets it, give no
    /// `next_at` in `report_of` from one of the three routes, or move a deadline in a refresh
    /// somebody asks for.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_rows_give_the_next_read_of_the_timer() {
        let (_dir, mut state, manager, _token) = crate::testing::served();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let text = format!(
            "[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n\n\
             [[source]]\nid = \"down\"\nurl = \"https://localhost:{port}/list.txt\"\nprivate = true\n"
        );
        // A fetcher with the store of this machine, where it has one. Without it the pass over
        // `down` is unreachable too, with another reason.
        let fetcher = blocklist_sources::Fetcher::new("test").ok();
        let passing = refreshing_with(&mut state, &manager, &text, fetcher);
        let blocking = state.blocking.clone().unwrap();
        let refresher = blocking.refresher.clone().unwrap();
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        refresher.sweep_waits_at(id("down"), Arc::clone(&entered), Arc::clone(&gate));
        let router = crate::testing::router(state, crate::Door::Api);

        let (_, _, before) = ask(&router, "GET", "/api/blocking/sources").await;
        assert!(before[0].get("next_at").is_none(), "{before}");
        assert!(before[1].get("next_at").is_none(), "{before}");

        let started = now_seconds();
        let timer = tokio::spawn(blocklist_sources::keep_current(
            refresher,
            std::collections::BTreeMap::new(),
        ));
        within(entered.acquire()).await.unwrap().forget();
        let parked = now_seconds();
        let (_, _, list) = ask(&router, "GET", "/api/blocking/sources").await;
        let every = list[0]["interval_minutes"].as_i64().unwrap() * 60;
        let at = list[0]["next_at"]
            .as_i64()
            .expect("a next read while the sweep is parked");
        assert!(
            at >= started + every && at <= parked + every + every / 10 + 1,
            "{list}"
        );
        assert!(list[1].get("next_at").is_none(), "{list}");

        gate.add_permits(1);
        let released = now_seconds();
        // The end of the sweep, which frees the pass for the refreshes below.
        within(async {
            while blocking.records.load().len() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        drop(within(passing.hold()).await);
        let swept = now_seconds();
        let (_, _, list) = ask(&router, "GET", "/api/blocking/sources").await;
        assert_eq!(list[1]["last_attempt"]["state"], "unreachable", "{list}");
        let retry = list[1]["next_at"].as_i64().unwrap();
        assert!(retry >= released + 30 && retry <= swept + 33 + 1, "{list}");

        // Within a second: each answer reads the deadline against the clock of its own read.
        let near = |shown: &serde_json::Value, wanted: i64| {
            shown
                .as_i64()
                .is_some_and(|shown| shown.abs_diff(wanted) <= 1)
        };
        let (status, _, body) = ask(&router, "POST", "/api/blocking/refresh").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(near(&body["sources"][0]["report"]["next_at"], at), "{body}");
        assert!(
            near(&body["sources"][1]["report"]["next_at"], retry),
            "{body}"
        );
        let (status, _, row) = ask(&router, "POST", "/api/blocking/sources/a/refresh").await;
        assert_eq!(status, StatusCode::OK, "{row}");
        assert!(near(&row["next_at"], at), "{row}");
        let (_, _, after) = ask(&router, "GET", "/api/blocking/sources").await;
        assert!(near(&after[0]["next_at"], at), "{after}");
        assert!(near(&after[1]["next_at"], retry), "{after}");
        timer.abort();
    }

    /// A request of `path` on `door`, with the bearer `token` where one is given, and as the socket's
    /// own uid where `local` is set: the status and the body.
    async fn ask_as(
        router: &axum::Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        local: bool,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let mut request = request.body(Body::empty()).unwrap();
        if local {
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
        }
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// The view of a failure follows the caller: a list at
    /// `127.0.0.1` with no `private` is refused, and an operator and a viewer read the words of its
    /// kind and no address in the list of the sources, in a refresh of every source and in the
    /// health, where an admin, and a caller on the socket with no credential, read the text. A token
    /// on the socket is judged by its role, and a token that proves nobody there reads the words.
    /// The kind is there for every role. Break: give the text to every role, judge the socket by the
    /// door alone, or pass no view to the refresh of every source.
    #[tokio::test]
    async fn a_role_below_admin_reads_the_kind_of_a_failure_and_no_address() {
        let text = "[[source]]\nid = \"house\"\nurl = \"https://127.0.0.1:9/list.txt\"\n";
        // The store of this machine, where it has one. Without one the pass fails for that reason,
        // and the views are held to it alike, with no address to hide.
        let fetcher = blocklist_sources::Fetcher::new("test").ok();
        let inside = fetcher.is_some();
        for role in [Role::Operator, Role::Viewer, Role::Admin] {
            let (_dir, mut state, manager, token) = crate::testing::served_as(role);
            refreshing_with(&mut state, &manager, text, fetcher.clone());
            let blocking = state.blocking.clone().unwrap();
            let refresher = blocking.refresher.clone().unwrap();
            let id = blocklist::SourceId::new("house").unwrap();
            assert!(matches!(
                refresher.one(&id, None).await,
                blocklist_sources::Refreshed::Ran(_)
            ));
            let attempt = blocking.records.load().get(&id).cloned().unwrap();
            let full = attempt.unreachable.clone().unwrap();
            let kind = attempt.unreached.unwrap();
            if inside {
                assert_eq!(kind, blocklist::record::Unreached::Inside, "{full}");
                assert!(full.contains("127.0.0.1"), "{full}");
            }
            let wanted = match role {
                Role::Admin => full.clone(),
                _ => String::from(kind.coarse()),
            };
            let api = crate::testing::router(state.clone(), crate::Door::Api);
            let (status, list) =
                ask_as(&api, "GET", "/api/blocking/sources", Some(&token), false).await;
            assert_eq!(status, StatusCode::OK, "{list}");
            assert_eq!(
                list[0]["last_attempt"]["problem"],
                wanted.as_str(),
                "{role:?}"
            );
            assert!(list[0]["last_attempt"]["unreached"].is_string(), "{list}");
            let (_, health) = ask_as(&api, "GET", "/api/health", Some(&token), false).await;
            assert_eq!(
                health["blocking"]["empty"][0]["problem"],
                wanted.as_str(),
                "{role:?}"
            );
            if role != Role::Viewer {
                let (status, run) =
                    ask_as(&api, "POST", "/api/blocking/refresh", Some(&token), false).await;
                assert_eq!(status, StatusCode::OK, "{run}");
                let row = &run["sources"][0];
                let again = blocking.records.load().get(&id).cloned().unwrap();
                let wanted = match role {
                    Role::Admin => again.unreachable.clone().unwrap(),
                    _ => String::from(again.unreached.unwrap().coarse()),
                };
                assert_eq!(
                    row["attempt"]["problem"],
                    wanted.as_str(),
                    "{role:?}: {run}"
                );
                assert_eq!(
                    row["report"]["last_attempt"]["problem"],
                    wanted.as_str(),
                    "{role:?}: {run}"
                );
            }
            if role != Role::Admin && inside {
                // The origin is configuration, which every role reads; the failure names no address.
                let said = list[0]["last_attempt"].to_string();
                assert!(!said.contains("127.0.0.1"), "{said}");
                assert!(
                    !health["blocking"].to_string().contains("127.0.0.1"),
                    "{health}"
                );
            }

            // On the socket: no credential and the kernel's word, the text; the token of the role,
            // its view; a token that proves nobody, the words.
            let socket = crate::testing::router(state.clone(), crate::Door::Socket);
            let (_, local) = ask_as(&socket, "GET", "/api/health", None, true).await;
            assert_eq!(local["blocking"]["empty"][0]["problem"], full.as_str());
            let (_, tokened) = ask_as(&socket, "GET", "/api/health", Some(&token), true).await;
            assert_eq!(
                tokened["blocking"]["empty"][0]["problem"],
                wanted.as_str(),
                "{role:?}"
            );
            let (_, nobody) = ask_as(&socket, "GET", "/api/health", Some("tdr_nobody"), true).await;
            assert_eq!(
                nobody["blocking"]["empty"][0]["problem"],
                kind.coarse(),
                "{role:?}: {nobody}"
            );
            let (_, sources) =
                ask_as(&socket, "GET", "/api/blocking/sources", Some(&token), true).await;
            assert_eq!(
                sources[0]["last_attempt"]["problem"],
                wanted.as_str(),
                "{role:?}"
            );
        }
    }
}
