//! The row of each act: the act of each route, the words of the row, an audit that takes no row, and
//! a worker that ends after its request.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use state::{Act, ActOutcome};
use tadoru_core::{Role, UnixSeconds, WayIn};

use super::*;
use crate::cache::{CacheAsk, CacheControl, FlushOutcome, OnDisk};
use crate::guard::{Ledger, ROUTES};
use crate::node_secrets::{ChangeDone, SecretAsk, SecretControl};
use crate::transfer_identity::{
    IdentityAsk, IdentityControl, IdentityDoor, TransferIdentityFacts, TransferIdentityLook,
    TransferIdentityMade, TransferIdentityRefusal, TransferIdentityReplaced,
};
use crate::tsig_keys::{AddedKey, KeyChange, KeyDone, TsigAsk, TsigControl};
use crate::zones::tests::call;

/// In each value that no row may hold.
const MARKER: &str = "marker5ec7";

/// How often a worker of the test server was asked.
type Asks = Arc<AtomicUsize>;

struct Server {
    _dirs: Vec<tempfile::TempDir>,
    _writer: crate::testing::LogHold,
    state: ApiState,
    router: Router,
    asks: Asks,
}

struct Door(Asks);

impl IdentityDoor for Door {
    fn known(&self) -> TransferIdentityLook {
        TransferIdentityLook::Absent
    }

    fn opened(&self, _deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        Ok(TransferIdentityLook::Absent)
    }

    fn make(
        &self,
        _ask: IdentityAsk,
        _deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(TransferIdentityMade {
            facts: TransferIdentityFacts {
                fingerprints: tadoru_core::Fingerprints {
                    certificate: [0xAB; 32],
                    public_key: [0x02; 32],
                },
                certificate: String::from("a certificate"),
                not_before: 1_796_000_000,
                not_after: 2_111_360_000,
            },
            replaced: TransferIdentityReplaced::Nothing,
        })
    }
}

fn flushed() -> FlushOutcome {
    FlushOutcome {
        flushed: tadoru_core::cached::Flushed::default(),
        on_disk: OnDisk::Removed,
    }
}

/// A server whose routes of an act each have a worker, which waits `slow` before it answers.
fn server(slow: Duration) -> Server {
    let (dir, mut state, manager, _token, writer) = crate::testing::served_with_writer(Role::Admin);
    let _passing = crate::blocking_refresh::tests::refreshing(&mut state, &manager);
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stub").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: Acting::server(),
                revision: None,
                payload: config::Payload::CreateFile {
                    path: std::path::PathBuf::from("zones/lab-stub/zone.toml"),
                    content: String::from(
                        "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
                    ),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let asks = Asks::default();
    let (cache, mut received) = CacheControl::channel();
    let seen = Arc::clone(&asks);
    tokio::spawn(async move {
        while let Some(ask) = received.recv().await {
            if let CacheAsk::Flush(ask) = ask {
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(slow).await;
                let _ = ask.reply.send(flushed());
            }
        }
    });
    let (secrets, mut received) = SecretControl::channel();
    let seen = Arc::clone(&asks);
    tokio::spawn(async move {
        while let Some(ask) = received.recv().await {
            if let SecretAsk::Change(ask) = ask {
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = ask.reply.send(Ok(ChangeDone {
                    reload: tadoru_core::Reload::None,
                    durable: true,
                    bound: None,
                    provider: None,
                }));
            }
        }
    });
    let (keys, mut received) = TsigControl::channel();
    let seen = Arc::clone(&asks);
    tokio::spawn(async move {
        while let Some(ask) = received.recv().await {
            if let TsigAsk::Change(ask) = ask {
                seen.fetch_add(1, Ordering::SeqCst);
                let done = match ask.change {
                    KeyChange::Add {
                        name, algorithm, ..
                    } => KeyDone::Added(AddedKey {
                        name,
                        algorithm,
                        secret_octets: 32,
                        made: false,
                        created_at: 1,
                        durable: true,
                        secret: None,
                    }),
                    KeyChange::Remove { .. } => KeyDone::Removed { durable: true },
                };
                let _ = ask.reply.send(Ok(done));
            }
        }
    });
    let (stubs, mut received) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(4);
    let seen = Arc::clone(&asks);
    tokio::spawn(async move {
        while let Some(ask) = received.recv().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = (ask.reply)(zone::RefreshAsked::Waiting);
        }
    });
    let (mut dirs, clocked, ..) = crate::zone_clock_resume::tests::held(Role::Admin);
    dirs.push(dir);
    state.cache = Some(cache);
    state.node_secrets = Some(secrets);
    state.tsig_control = Some(keys);
    state.transfer_identity = Some(IdentityControl::new(Arc::new(Door(Arc::clone(&asks)))));
    state.stub_refresh = Some(crate::StubRefresh::new(
        stubs,
        crate::Published::new(Arc::default()),
    ));
    state.zone_clock = clocked.zone_clock;
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    Server {
        _dirs: dirs,
        _writer: writer,
        state,
        router,
        asks,
    }
}

fn sent(method: &str, path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn acts(state: &ApiState) -> Vec<Act> {
    state.config.acts().recent(100).unwrap()
}

/// One request of an act, and the words of its row.
struct Step {
    /// The method and the path of the row of `ROUTES`.
    route: (&'static str, &'static str),
    path: &'static str,
    body: String,
    action: ActAction,
    object: Option<&'static str>,
    detail: Option<String>,
}

/// Each act of the API, once.
fn steps() -> Vec<Step> {
    let step = |method, route, path, body: &str, action, object, detail: Option<&str>| Step {
        route: (method, route),
        path,
        body: body.to_owned(),
        action,
        object,
        detail: detail.map(str::to_owned),
    };
    let secret = format!("{{\"value\":\"{MARKER}\"}}");
    // The octets of the marker and of padding, in base64.
    let key = "{\"name\":\"xfr.example\",\"algorithm\":\"hmac-sha256\",\
               \"secret_base64\":\"bWFya2VyNWVjN21hcmtlcjVlYzdtYXJrZXI1ZWM3YWE=\"}";
    let name = format!("{{\"name\":\"{MARKER}.example\"}}");
    let state = "/api/blocking/state";
    let one = "/api/node/secrets/{name}";
    let password = "/api/node/secrets/tls_pkcs12_password";
    let shared = "/api/secrets/{name}";
    let client = "/api/secrets/oidc_client_secret";
    vec![
        step(
            "PUT",
            state,
            state,
            "{\"disabled\":true,\"seconds\":600}",
            ActAction::BlockingOff,
            None,
            Some("600 seconds"),
        ),
        step(
            "PUT",
            state,
            state,
            "{\"disabled\":true}",
            ActAction::BlockingOff,
            None,
            Some("until an enable"),
        ),
        step(
            "PUT",
            state,
            state,
            "{\"disabled\":false}",
            ActAction::BlockingOn,
            None,
            None,
        ),
        step(
            "POST",
            "/api/blocking/sources/{id}/refresh",
            "/api/blocking/sources/a/refresh",
            "",
            ActAction::ListRefresh,
            Some("a"),
            None,
        ),
        step(
            "POST",
            "/api/blocking/refresh",
            "/api/blocking/refresh",
            "",
            ActAction::ListRefresh,
            Some("all"),
            None,
        ),
        step(
            "POST",
            "/api/cache/flush",
            "/api/cache/flush",
            &name,
            ActAction::CacheFlush,
            Some("one name"),
            None,
        ),
        step(
            "POST",
            "/api/cache/flush",
            "/api/cache/flush",
            "{\"all\":true}",
            ActAction::CacheFlush,
            Some("all"),
            None,
        ),
        step(
            "PUT",
            one,
            password,
            &secret,
            ActAction::SecretSet,
            Some("tls_pkcs12_password"),
            None,
        ),
        step(
            "DELETE",
            one,
            password,
            "",
            ActAction::SecretClear,
            Some("tls_pkcs12_password"),
            None,
        ),
        step(
            "PUT",
            shared,
            client,
            &secret,
            ActAction::SecretSet,
            Some("oidc_client_secret"),
            None,
        ),
        step(
            "DELETE",
            shared,
            client,
            "",
            ActAction::SecretClear,
            Some("oidc_client_secret"),
            None,
        ),
        step(
            "POST",
            "/api/tsig-keys",
            "/api/tsig-keys",
            key,
            ActAction::TsigAdd,
            Some("xfr.example"),
            None,
        ),
        step(
            "DELETE",
            "/api/tsig-keys/{name}",
            "/api/tsig-keys/xfr.example",
            "",
            ActAction::TsigRemove,
            Some("xfr.example"),
            None,
        ),
        step(
            "POST",
            crate::transfer_identity::PATH,
            crate::transfer_identity::PATH,
            "{}",
            ActAction::TransferIdentity,
            Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="),
            None,
        ),
        step(
            "POST",
            "/api/queries/redact",
            "/api/queries/redact",
            "{\"column\":\"name\",\"purge\":true}",
            ActAction::LogRedact,
            Some("name"),
            Some("purge"),
        ),
        step(
            "POST",
            "/api/zone-clock/resume",
            "/api/zone-clock/resume",
            "",
            ActAction::ClockResume,
            None,
            None,
        ),
        step(
            "POST",
            "/api/zones/{id}/refresh",
            "/api/zones/lab-stub/refresh",
            "",
            ActAction::ZoneRefresh,
            Some("lab-stub"),
            None,
        ),
    ]
}

/// The one act whose row another test holds, because it needs a list that a gate refused.
const ELSEWHERE: [(&str, &str); 1] = [("POST", "/api/blocking/sources/{id}/accept")];

/// Each act writes one row that says who, how, with which token, on what, and that it is done. A
/// route of the table with an act and no step here fails, so a new act cannot come without its row.
/// Break: take `begin` out of one route.
#[tokio::test]
async fn each_act_writes_its_row() {
    let server = server(Duration::ZERO);
    for route in ROUTES {
        let Ledger::Acts(action) = route.ledger else {
            continue;
        };
        let known = (route.method.as_str(), route.path);
        let step = steps()
            .iter()
            .any(|step| step.route == known && step.action == action);
        assert!(step || ELSEWHERE.contains(&known), "{known:?} has no test");
    }
    for (count, step) in steps().into_iter().enumerate() {
        let (method, _) = step.route;
        let what = format!("{method} {}", step.path);
        let (status, _, body) = call(&server.router, sent(method, step.path, &step.body)).await;
        assert!(status.is_success(), "{what}: {status} {body}");
        let row = &ended(&server.state).await;
        assert_eq!(acts(&server.state).len(), count + 1, "{what}");
        let named = ROUTES
            .iter()
            .find(|route| (route.method.as_str(), route.path) == step.route)
            .unwrap();
        assert!(matches!(named.ledger, Ledger::Acts(_)), "{what}");
        assert_eq!(row.action, step.action.label(), "{what}");
        assert_eq!(row.object.as_deref(), step.object, "{what}");
        assert_eq!(row.detail, step.detail, "{what}");
        assert!(
            matches!(row.outcome, ActOutcome::Done { .. }),
            "{what}: {row:?}"
        );
        assert_eq!(row.how, Some(WayIn::Token), "{what}");
        assert!(row.credential.is_some(), "{what}");
        assert!(!format!("{row:?}").contains(MARKER), "{what}: {row:?}");
    }
    // Nor in a file of the state, so also not in a page that SQLite freed or in a line of a job.
    let root = &server.state.config.roots().state.path;
    let mut read = 0;
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            let held = bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes());
            assert!(!held, "{}", path.display());
            read += usize::from(path.file_name().is_some_and(|name| name == "state.sqlite"));
        }
    }
    assert_eq!(read, 1, "the test read no state.sqlite");
}

/// Where the audit takes no row, no worker is asked and the answer is 503 `audit-unavailable`. The
/// switch of blocking alone runs. Break: ask the worker before the row.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_act_with_no_row_does_not_run() {
    let server = server(Duration::ZERO);
    let root = server.state.config.roots().state.path.clone();
    let ledger = state::ControlStore::open(&root).unwrap();
    ledger.fail_acts_for_tests(true);
    for step in steps() {
        let (method, _) = step.route;
        let (status, _, body) = call(&server.router, sent(method, step.path, &step.body)).await;
        let what = format!("{method} {}: {status} {body}", step.path);
        if matches!(step.action, ActAction::BlockingOff | ActAction::BlockingOn) {
            assert_eq!(status, StatusCode::OK, "{what}");
            let on = matches!(**server.state.switch.load(), tadoru_core::Switch::On);
            assert_eq!(on, step.action == ActAction::BlockingOn, "{what}");
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
            assert!(body.contains("audit-unavailable"), "{what}");
        }
    }
    assert_eq!(server.asks.load(Ordering::SeqCst), 0);
    ledger.fail_acts_for_tests(false);
    assert_eq!(acts(&server.state), []);
}

/// A row that comes after the wait is no act: the answer is 503, the worker is not asked, and the
/// row says that nothing started. Break: leave a late row as it is.
#[tokio::test]
async fn a_late_row_is_an_act_that_did_not_start() {
    let server = server(Duration::ZERO);
    let root = server.state.config.roots().state.path.clone();
    hooks::slow_next_begin(&root, BEGIN_WAIT + Duration::from_millis(500));
    let (status, _, body) = call(
        &server.router,
        sent("POST", "/api/cache/flush", "{\"all\":true}"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let row = ended(&server.state).await;
    assert!(
        matches!(&row.outcome, ActOutcome::Failed { problem, .. } if problem == "not-started"),
        "{row:?}"
    );
    assert_eq!(server.asks.load(Ordering::SeqCst), 0);
}

/// A timed pause lasts its whole time also where its row took long. Break: read the clock before
/// the row.
#[tokio::test]
async fn a_slow_row_takes_nothing_from_a_pause() {
    let server = server(Duration::ZERO);
    let root = server.state.config.roots().state.path.clone();
    hooks::slow_next_begin(&root, Duration::from_millis(1_500));
    let began = Instant::now();
    let body = "{\"disabled\":true,\"seconds\":60}";
    let (status, _, answer) = call(&server.router, sent("PUT", "/api/blocking/state", body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let tadoru_core::Switch::OffUntil(until) = **server.state.switch.load() else {
        panic!("the switch is not off for a time");
    };
    assert!(until >= began + Duration::from_millis(61_500));
}

/// The newest act, once it has its end.
async fn ended(state: &ApiState) -> Act {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let row = acts(state).into_iter().next();
        if let Some(row) = row
            && row.outcome != ActOutcome::Started
        {
            return row;
        }
        assert!(Instant::now() < until, "the act has no end");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A client that goes away takes nothing from the row: the worker ends, and the row says so. Break:
/// write the end in the handler.
#[tokio::test]
async fn a_client_that_goes_leaves_the_end_of_the_row() {
    let server = server(Duration::from_millis(500));
    let request = call(
        &server.router,
        sent("POST", "/api/cache/flush", "{\"all\":true}"),
    );
    let asks = Arc::clone(&server.asks);
    let asked = async {
        while asks.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        answer = request => panic!("the flush answered before its worker: {answer:?}"),
        () = asked => {}
    }
    let row = ended(&server.state).await;
    assert!(matches!(row.outcome, ActOutcome::Done { .. }), "{row:?}");
}

/// The ways an act ends through the relay: an answer, a caller that went away, a worker that went with no answer, and an ask
/// that nobody took. Break: hold the sender of the route while the relay waits for its word, and
/// the route waits forever.
#[tokio::test]
async fn the_relay_ends_the_row_as_the_worker_did() {
    let server = server(Duration::ZERO);
    let by = Acting::server();
    let begin = || begin(&server.state, &by, What::Flush(Reach::All));
    let judge = |outcome: &u8| match outcome {
        0 => Ended::Done,
        1 => Ended::Failed("one"),
        _ => Ended::Unknown,
    };

    let (worker, route, _untaken) = begin().await.ok().unwrap().relay(judge);
    worker.send(1).unwrap();
    assert_eq!(route.await, Ok(1));
    let row = ended(&server.state).await;
    assert!(matches!(&row.outcome, ActOutcome::Failed { problem, .. } if problem == "one"));

    // The caller went away before the worker ended.
    let (worker, route, _untaken) = begin().await.ok().unwrap().relay(judge);
    drop(route);
    tokio::task::yield_now().await;
    worker.send(0).unwrap();
    let row = ended(&server.state).await;
    assert!(matches!(row.outcome, ActOutcome::Done { .. }), "{row:?}");

    let (worker, route, untaken) = begin().await.ok().unwrap().relay(judge);
    drop(worker);
    let gone = tokio::time::timeout(Duration::from_secs(5), route).await;
    assert!(gone.unwrap().is_err());
    untaken.because("not-taken");
    let row = ended(&server.state).await;
    assert!(matches!(&row.outcome, ActOutcome::Failed { problem, .. } if problem == "not-taken"));

    let (worker, route, untaken) = begin().await.ok().unwrap().relay(judge);
    drop((worker, untaken));
    assert!(route.await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(acts(&server.state)[0].outcome, ActOutcome::Started);
}

/// An end that the ledger refuses once is written again, and the answer of the worker does not wait
/// for it. Break: one try, or the end before the answer.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_end_that_failed_comes_again() {
    let server = server(Duration::ZERO);
    let root = server.state.config.roots().state.path.clone();
    let ledger = state::ControlStore::open(&root).unwrap();
    let begun = begin(&server.state, &Acting::server(), What::ResumeClock).await;
    ledger.fail_acts_for_tests(true);
    let answer = begun.ok().unwrap().run(async { 7 }, |_| Ended::Done);
    assert_eq!(answer.await, Ok(7));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(acts(&server.state)[0].outcome, ActOutcome::Started);
    ledger.fail_acts_for_tests(false);
    let row = ended(&server.state).await;
    assert!(matches!(row.outcome, ActOutcome::Done { .. }), "{row:?}");
}

/// An act that panicked leaves its row at `started`: nobody knows what it did. Break: end it as
/// failed.
#[tokio::test]
async fn an_act_that_panicked_has_no_end() {
    let server = server(Duration::ZERO);
    let begun = begin(&server.state, &Acting::server(), What::ResumeClock).await;
    let act = async { std::panic::panic_any("the test") };
    let answer = begun.ok().unwrap().run(act, |_: &()| Ended::Done);
    assert!(answer.await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(acts(&server.state)[0].outcome, ActOutcome::Started);
}

/// A name that no list has gets 404 and no row, so a caller cannot fill the audit with names.
/// Break: write the row before the name is looked up.
#[tokio::test]
async fn a_list_that_nobody_configured_gets_no_row() {
    let server = server(Duration::ZERO);
    let path = "/api/blocking/sources/nobody/refresh";
    let (status, _, body) = call(&server.router, sent("POST", path, "")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(acts(&server.state), []);
}

/// An accept of a list with nothing refused has its row, which says why it failed and repeats nothing
/// of the request. Break: judge an accept as done, or keep the checksum as it was sent.
#[tokio::test]
async fn an_accept_says_why_it_failed_and_not_what_was_sent() {
    let server = server(Duration::ZERO);
    let checksum = "ab".repeat(32);
    let path = "/api/blocking/sources/a/accept";
    let body = format!("{{\"checksum\":\"{checksum}\"}}");
    let (status, _, answer) = call(&server.router, sent("POST", path, &body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    let row = &ended(&server.state).await;
    assert_eq!(row.action, "list-accept");
    assert_eq!(row.object.as_deref(), Some("a"));
    assert_eq!(row.detail, None);
    assert!(
        matches!(&row.outcome, ActOutcome::Failed { problem, .. } if problem == "nothing-refused"),
        "{row:?}"
    );
}

/// The routes that change something and that the walk below does not call, each with why. The tests of
/// each route hold its row: no change of the configuration lands outside of a command, and a command
/// takes who gives it.
const NOT_WALKED: [(&str, &str, &str); 33] = [
    (
        "POST",
        "/api/zones/{id}/signing/rollover",
        "a build that signs: a test of the whole server reads its row",
    ),
    (
        "POST",
        "/api/zones/{id}/signing/rollover/finish",
        "it needs a key that changes: a test of the whole server reads its row",
    ),
    (
        "POST",
        "/api/zones/{id}/signing/rollover/cancel",
        "it needs a key that changes: a test of the whole server reads its row",
    ),
    (
        "POST",
        "/api/zones/{id}/signing/rollover/confirm",
        "it needs a look at the servers: the tests of the config manager read its row",
    ),
    (
        "POST",
        crate::zone_signing::import::PATH,
        "the socket alone, and a build that signs: a test of the whole server reads its row",
    ),
    (
        "POST",
        crate::signing_override::PATH,
        "it needs a held zone and its key file: a test of the whole server reads its row",
    ),
    (
        "POST",
        "/api/setup",
        "it works once, before the first admin",
    ),
    (
        "PUT",
        crate::list_upload::route::PATH,
        "a list file and its gates",
    ),
    (
        "DELETE",
        crate::list_upload::route::PATH,
        "a list file that an upload made",
    ),
    ("POST", crate::list_import::PATH, "it fetches a page"),
    ("PUT", "/api/zones/{id}/import", "a whole zone file"),
    (
        "POST",
        "/api/zones/{id}/records",
        "it needs the journal of a served zone",
    ),
    (
        "POST",
        "/api/zones/{id}/records/import",
        "it needs the journal of a served zone",
    ),
    (
        "POST",
        "/api/zones/{id}/checkpoint",
        "it needs the journal of a served zone",
    ),
    (
        "POST",
        "/api/zones/{id}/convert",
        "it needs a second kind of zone",
    ),
    (
        "POST",
        "/api/zones/{id}/catalog/release",
        "it needs a member of a catalog",
    ),
    (
        "PUT",
        "/api/node/pkcs12",
        "it needs the task of the secrets",
    ),
    (
        "POST",
        "/api/session",
        "it takes a password and gives a cookie",
    ),
    ("DELETE", "/api/session", "it takes the cookie of a session"),
    (
        "DELETE",
        "/api/sessions/{id}",
        "it needs a session that a login made",
    ),
    (
        "DELETE",
        "/api/accounts/{account}/sessions",
        "it needs a session that a login made",
    ),
    (
        "POST",
        "/api/revisions/{revision}/rollback",
        "it needs a kept revision",
    ),
    ("PUT", "/api/zones/{id}/signing", "this build signs no zone"),
    (
        "POST",
        "/api/zones/{id}/freeze",
        "it needs the journal of a served zone",
    ),
    (
        "POST",
        "/api/zones/{id}/thaw",
        "it needs the journal of a served zone",
    ),
    (
        "PATCH",
        "/api/sign-in-settings",
        "it takes the password of the caller",
    ),
    (
        "PUT",
        "/api/sign-in-settings/groups",
        "it takes the password of the caller",
    ),
    ("POST", "/api/tokens", "it takes the password of the caller"),
    (
        "POST",
        "/api/accounts/{account}/tokens",
        "it takes the password of the caller",
    ),
    (
        "POST",
        "/api/accounts/{account}/recovery-codes",
        "it takes the password of the caller",
    ),
    (
        "PUT",
        "/api/accounts/{account}/totp",
        "it takes the code of a seed that waits",
    ),
    (
        "DELETE",
        "/api/accounts/{account}/totp",
        "it takes the password of the caller",
    ),
    (
        "DELETE",
        "/api/tokens/{token}",
        "it takes a token that the route above made",
    ),
];

/// How many rows each ledger has: the commands, the changes of the accounts and the acts of the
/// sessions.
fn ledgers(state: &ApiState) -> [usize; 3] {
    [
        state
            .config
            .audit(UnixSeconds::new(0), 1_000)
            .unwrap()
            .len(),
        state.auth.account_changes(1_000).unwrap().len(),
        state.auth.session_acts(1_000).unwrap().len(),
    ]
}

/// The routes that the walk called.
struct Walk {
    server: Server,
    called: Vec<(String, &'static str)>,
}

impl Walk {
    /// Send one change, which works and gives its ledger a row. It gives the body and the entity tag.
    async fn step(
        &mut self,
        route: &'static str,
        path: &str,
        request: Request<Body>,
    ) -> (serde_json::Value, Option<String>) {
        let method = request.method().as_str().to_owned();
        let row = ROUTES
            .iter()
            .find(|row| row.method.as_str() == method && row.path == route)
            .unwrap();
        let before = ledgers(&self.server.state);
        let (status, tag, body) = call(&self.server.router, request).await;
        let what = format!("{method} {path}: {status} {body}");
        assert!(status.is_success(), "{what}");
        let after = ledgers(&self.server.state);
        let at = match row.ledger {
            Ledger::Commands => 0,
            Ledger::Accounts => 1,
            Ledger::Sessions => 2,
            other => panic!("{what}: {other:?}"),
        };
        assert!(after[at] > before[at], "no row in its ledger: {what}");
        self.called.push((method, route));
        (serde_json::from_str(&body).unwrap_or_default(), tag)
    }

    async fn sent(
        &mut self,
        method: &str,
        route: &'static str,
        path: &str,
        body: &str,
    ) -> (serde_json::Value, Option<String>) {
        self.step(route, path, sent(method, path, body)).await
    }
}

/// Each change gives its ledger a row, and a route that changes something is in the walk, in the steps
/// of the acts, or in the list with its reason. Break: add a route to the table and nothing here.
#[tokio::test]
async fn each_change_has_a_row_in_its_ledger() {
    let mut walk = Walk {
        server: server(Duration::ZERO),
        called: Vec::new(),
    };
    for (path, body) in [
        ("/api/server", "{\"max_retries\":3}"),
        ("/api/node", "{\"name\":\"walk\"}"),
        ("/api/blocking", "{\"enabled\":true}"),
        (
            "/api/clients",
            "{\"client\":[{\"name\":\"desk\",\"addresses\":[\"192.0.2.11\"]}]}",
        ),
    ] {
        walk.sent("PATCH", path, path, body).await;
    }
    for (path, body) in [
        ("/api/server", "max_retries = 4\n"),
        ("/api/node", "name = \"other\"\n"),
        ("/api/blocking", "enabled = true\n"),
        ("/api/clients", ""),
    ] {
        let mut request = sent("PUT", path, body);
        let text = "text/plain".parse().unwrap();
        request.headers_mut().insert("content-type", text);
        walk.step(path, path, request).await;
    }
    let zone = "{\"id\":\"walk-zone\",\"name\":\"walk.test\",\"kind\":\"primary\",\
                \"name_server\":\"ns.walk.test\",\"addresses\":[\"192.0.2.53\"]}";
    walk.sent("POST", "/api/zones", "/api/zones", zone).await;
    let one = "/api/zones/walk-zone";
    walk.sent("PATCH", "/api/zones/{id}", one, "{\"enabled\":false}")
        .await;
    walk.sent("DELETE", "/api/zones/{id}", one, "").await;

    let (made, _) = walk
        .sent(
            "POST",
            "/api/accounts",
            "/api/accounts",
            "{\"name\":\"bob\",\"role\":\"viewer\"}",
        )
        .await;
    let bob = format!("/api/accounts/{}", made["id"].as_str().unwrap());
    walk.sent(
        "PATCH",
        "/api/accounts/{account}",
        &bob,
        "{\"display\":\"Bob\"}",
    )
    .await;
    let rights = "{\"sections\":[{\"section\":\"cache\",\"level\":\"modify\"}],\"zones\":[]}";
    walk.sent(
        "PUT",
        "/api/accounts/{account}/rights",
        &format!("{bob}/rights"),
        rights,
    )
    .await;
    let password = "{\"password\":\"a long enough passphrase\",\"proof\":{\"password\":\"a long enough passphrase\"}}";
    let of_bob = format!("{bob}/password");
    // The password of another account takes a person, and no token.
    let by_a_person = crate::routes::tests::person_on_tcp(&walk.server.state.auth)
        .method("PUT")
        .uri(&of_bob)
        .header("content-type", "application/json")
        .body(Body::from(password))
        .unwrap();
    walk.step("/api/accounts/{account}/password", &of_bob, by_a_person)
        .await;
    let (made, _) = walk
        .sent(
            "POST",
            "/api/account-groups",
            "/api/account-groups",
            "{\"name\":\"team\",\"role\":\"viewer\"}",
        )
        .await;
    let team = format!("/api/account-groups/{}", made["id"].as_str().unwrap());
    walk.sent(
        "PATCH",
        "/api/account-groups/{group}",
        &team,
        "{\"name\":\"crew\"}",
    )
    .await;
    walk.sent(
        "PUT",
        "/api/account-groups/{group}/rights",
        &format!("{team}/rights"),
        rights,
    )
    .await;
    let member = format!("{team}/members/{}", bob.rsplit('/').next().unwrap());
    let members = "/api/account-groups/{group}/members/{account}";
    walk.sent("PUT", members, &member, "").await;
    walk.sent("DELETE", members, &member, "").await;
    walk.sent("DELETE", "/api/account-groups/{group}", &team, "")
        .await;
    walk.sent("DELETE", "/api/accounts/{account}", &bob, "")
        .await;

    for route in ROUTES {
        if matches!(route.ledger, Ledger::None(_) | Ledger::Acts(_)) {
            continue;
        }
        let method = route.method.as_str();
        let known = walk
            .called
            .iter()
            .any(|(m, path)| m == method && *path == route.path)
            || NOT_WALKED
                .iter()
                .any(|(m, path, _)| (*m, *path) == (method, route.path));
        assert!(known, "{method} {} is in no list of this test", route.path);
    }
}
