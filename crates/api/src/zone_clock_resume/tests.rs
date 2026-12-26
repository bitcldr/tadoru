#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Clock, Role};
use zone_store::zone_clock::{ClockFile, Reading, Reliance, Sample, SharedClock, ZoneClock};

use tower::ServiceExt as _;

use crate::zones::tests::call;

/// 2026-11-11T15:00:00Z.
const T: u64 = 1_794_409_200;

/// The host and the gate of a clock in a test, which the test moves.
#[derive(Clone)]
pub(crate) struct Controls {
    host: Arc<Mutex<Reading>>,
    wrong: Arc<AtomicBool>,
    incoherent: Arc<AtomicBool>,
}

/// A state of the API with a held zone clock in a directory of its own, the controls of that
/// clock, and a token of `role`.
pub(crate) fn held(
    role: Role,
) -> (
    Vec<tempfile::TempDir>,
    crate::ApiState,
    Controls,
    PathBuf,
    String,
) {
    let (dir, mut state, _manager, token) = crate::testing::served_as(role);
    let clock_dir = tempfile::tempdir().unwrap();
    let controls = Controls {
        host: Arc::new(Mutex::new(Reading::new(
            UNIX_EPOCH + Duration::from_secs(T),
            Duration::from_secs(1_000),
        ))),
        wrong: Arc::default(),
        incoherent: Arc::default(),
    };
    let start = *controls.host.lock().unwrap();
    let (mut clock, _) = ZoneClock::start(clock_dir.path(), start, Reliance::Nothing);
    // A step of 10 minutes, so the clock holds.
    let stepped = Reading::new(
        start.wall() + Duration::from_secs(660),
        start.boot() + Duration::from_secs(60),
    );
    *controls.host.lock().unwrap() = stepped;
    assert!(clock.tick(stepped, Clock::Synchronized).step.is_some());
    let (host, wrong, incoherent) = (
        Arc::clone(&controls.host),
        Arc::clone(&controls.wrong),
        Arc::clone(&controls.incoherent),
    );
    state.zone_clock = Some(Arc::new(SharedClock::new(
        clock,
        move || {
            let reading = *host.lock().unwrap();
            match incoherent.load(Ordering::SeqCst) {
                true => Sample::Incoherent(reading),
                false => Sample::Coherent(reading),
            }
        },
        move |_| match wrong.load(Ordering::SeqCst) {
            true => Clock::Wrong,
            false => Clock::Synchronized,
        },
    )));
    let path = clock_dir.path().to_path_buf();
    (vec![dir, clock_dir], state, controls, path, token)
}

/// A clock at `wall` seconds that no time client set, past the grace window, after one tick. Its
/// directory lives as long as the clock.
pub(crate) fn clock_with_no_witness(wall: u64) -> (tempfile::TempDir, Arc<SharedClock>) {
    let dir = tempfile::tempdir().unwrap();
    let reading = Reading::new(
        UNIX_EPOCH + Duration::from_secs(wall),
        Duration::from_secs(1_000),
    );
    let (clock, _) = ZoneClock::start(dir.path(), reading, Reliance::Nothing);
    let sample = move || Sample::Coherent(reading);
    let shared = Arc::new(SharedClock::new(clock, sample, |_| Clock::Assumed));
    shared.tick().unwrap();
    (dir, shared)
}

/// The resume, with a bearer `token` where one is given.
fn post(token: Option<&str>) -> Request<Body> {
    let mut request = Request::builder().method("POST").uri(super::PATH);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    request.body(Body::empty()).unwrap()
}

/// The resume of the socket with the kernel's word for uid 998, with `token` where one is given.
fn local(token: Option<&str>) -> Request<Body> {
    let mut request = post(token);
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

fn text(dir: &Path) -> String {
    std::fs::read_to_string(dir.join(zone_store::zone_clock::FILE)).unwrap()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// A resume of an operator ends the hold: the answer says when and that a hold ended, the clock
/// runs, and the file has no hold.
#[tokio::test]
async fn a_resume_ends_a_hold() {
    let (_dirs, state, _controls, dir, token) = held(Role::Operator);
    let clock = Arc::clone(state.zone_clock.as_ref().unwrap());
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["held_before"], true, "{body}");
    assert_eq!(json(&body)["resumed_at"], T + 660, "{body}");
    assert_eq!(clock.held(), Some(false));
    let ClockFile::Read(stored) = zone_store::zone_clock::read(&dir) else {
        panic!("the file reads");
    };
    assert_eq!(stored.hold(), None);
}

/// The gate `Wrong` refuses the resume with `clock-wrong`, and nothing changes. The control: the
/// same request after the gate is right ends the hold.
#[tokio::test]
async fn a_resume_is_refused_under_the_gate_wrong() {
    let (_dirs, state, controls, dir, token) = held(Role::Operator);
    let clock = Arc::clone(state.zone_clock.as_ref().unwrap());
    let router = crate::testing::router(state, crate::Door::Api);
    let before = text(&dir);
    controls.wrong.store(true, Ordering::SeqCst);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["type"], "/problems/clock-wrong", "{body}");
    assert_eq!((clock.held(), text(&dir)), (Some(true), before));
    controls.wrong.store(false, Ordering::SeqCst);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A case of a caller: its name, the door, the role of its token, the request with that token,
/// and the status that it gets.
type Case = (
    &'static str,
    crate::Door,
    Role,
    fn(&str) -> Request<Body>,
    StatusCode,
);

/// A caller with no role, at each door, and each credential that wins over the kernel's word on
/// the socket. Each refusal leaves the clock held and its file as it was. The
/// controls: an operator over TCP, and the kernel's word alone on the socket, end the hold.
#[tokio::test]
async fn a_caller_with_no_role_is_refused() {
    let cases: [Case; 7] = [
        (
            "no credential over TCP",
            crate::Door::Api,
            Role::Operator,
            |_| post(None),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a viewer over TCP",
            crate::Door::Api,
            Role::Viewer,
            |token| post(Some(token)),
            StatusCode::FORBIDDEN,
        ),
        (
            "a viewer on the socket",
            crate::Door::Socket,
            Role::Viewer,
            |token| local(Some(token)),
            StatusCode::FORBIDDEN,
        ),
        (
            "a bad credential on the socket",
            crate::Door::Socket,
            Role::Operator,
            |_| local(Some("guess.wrong")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a socket with no word of the kernel",
            crate::Door::Socket,
            Role::Operator,
            |_| post(None),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "an operator over TCP",
            crate::Door::Api,
            Role::Operator,
            |token| post(Some(token)),
            StatusCode::OK,
        ),
        (
            "the kernel's word on the socket",
            crate::Door::Socket,
            Role::Operator,
            |_| local(None),
            StatusCode::OK,
        ),
    ];
    for (name, door, role, request, expected) in cases {
        let (_dirs, state, _controls, dir, token) = held(role);
        let clock = Arc::clone(state.zone_clock.as_ref().unwrap());
        let router = crate::testing::router(state, door);
        let before = text(&dir);
        let (status, _, body) = call(&router, request(&token)).await;
        assert_eq!(status, expected, "{name}: {body}");
        match expected {
            StatusCode::OK => assert_eq!(clock.held(), Some(false), "{name}"),
            _ => assert_eq!((clock.held(), text(&dir)), (Some(true), before), "{name}"),
        }
    }
}

/// A session cookie on the socket without its forgery token is refused, though the kernel's word
/// is there too: the cookie wins.
#[tokio::test]
async fn a_session_without_its_forgery_token_is_refused_on_the_socket() {
    let (_dirs, state, _controls, dir, _) = held(Role::Operator);
    let clock = Arc::clone(state.zone_clock.as_ref().unwrap());
    let cookie = session(&state);
    let router = crate::testing::router(state, crate::Door::Socket);
    let before = text(&dir);
    let mut request = local(None);
    request
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!((clock.held(), text(&dir)), (Some(true), before));
    // The control: the same session with its forgery token resumes.
    let mut request = local(None);
    request
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    request
        .headers_mut()
        .insert("x-csrf-token", "the-forgery-token".parse().unwrap());
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(clock.held(), Some(false));
}

/// A panic under the lock of the clock breaks it, and the route answers 500 `clock-broken`.
#[tokio::test]
async fn a_broken_clock_answers_clock_broken() {
    let (_dir, mut state, _manager, token) = crate::testing::served_as(Role::Operator);
    let clock_dir = tempfile::tempdir().unwrap();
    let start = Reading::new(
        UNIX_EPOCH + Duration::from_secs(T),
        Duration::from_secs(1_000),
    );
    let (clock, _) = ZoneClock::start(clock_dir.path(), start, Reliance::Nothing);
    let panics = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&panics);
    let shared = Arc::new(SharedClock::new(
        clock,
        move || {
            assert!(
                !flag.swap(false, Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(start)
        },
        |_| Clock::Synchronized,
    ));
    let poison = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || shared.tick().map(|_| ()))
    };
    assert!(poison.join().is_err(), "the tick panicked under the lock");
    state.zone_clock = Some(shared);
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(json(&body)["type"], "/problems/clock-broken", "{body}");
}

/// A write that fails at the sync of the directory answers `clock-unwritten`, and the detail says
/// so in the words of the server. The hook of the state root fails the write on
/// the blocking pool, and the clock stays held until a resume.
///
/// The hook is in a build with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_failed_sync_of_the_directory_answers_with_its_detail() {
    let (_dirs, state, _controls, dir, token) = held(Role::Operator);
    let clock = Arc::clone(state.zone_clock.as_ref().unwrap());
    let router = crate::testing::router(state, crate::Door::Api);
    zone_store::zone_clock::fail_next_directory_sync_for_tests(&dir);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let problem = json(&body);
    assert_eq!(problem["type"], "/problems/clock-unwritten", "{body}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("the directory of the state root could not be synced"),
        "{body}"
    );
    assert_eq!(
        zone_store::zone_clock::clock_failures_left_for_tests(&dir),
        0
    );
    assert_eq!(clock.held(), Some(true));
    let ClockFile::Read(stored) = zone_store::zone_clock::read(&dir) else {
        panic!("the file reads");
    };
    assert_eq!(
        stored.hold().map(|hold| hold.ends()),
        Some(zone_store::zone_clock::HoldEnd::Resume)
    );
}

/// An incoherent sample answers `clock-unsampled` with `Retry-After: 1`, and a state with no clock
/// answers `clock-off`.
#[tokio::test]
async fn an_incoherent_sample_and_a_missing_clock_are_unavailable() {
    let (_dirs, state, controls, _dir, token) = held(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    controls.incoherent.store(true, Ordering::SeqCst);
    let response = router.clone().oneshot(post(Some(&token))).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers().get("retry-after").unwrap(), "1");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(json(&body)["type"], "/problems/clock-unsampled", "{body}");

    let mut state = state;
    state.zone_clock = None;
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(&router, post(Some(&token))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/clock-off", "{body}");
}

/// A session cookie for the tester, whose forgery token is `the-forgery-token`.
fn session(state: &crate::ApiState) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier = tester.verifier.clone().unwrap();
    assert!(
        state
            .auth
            .start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: UnixSeconds::new(now),
                    expires_at: UnixSeconds::new(now + 600),
                },
                &verifier,
                None
            )
            .unwrap()
    );
    format!("tadoru_session={}", whole.expose())
}
