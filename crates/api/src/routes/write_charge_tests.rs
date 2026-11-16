//! A write made from a body keeps the charge of the body until the task that holds it ends, also
//! past its answer (task 26d of `11-console-parity/02-allow-and-block-lists.md`, review IR-K-001,
//! decision 650). Each test holds the lock of the applier with a change of its own, sends one
//! request, lets the deadline pass, and reads the protected budget: the bytes stay taken after
//! the `503`, and come back once the held change lets the task end.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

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
/// recorded with an identity made of the body: a new zone whose id is taken (review WC-A-003),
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
    _writer: state::telemetry::Writer,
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
        revision: None,
        payload: setup,
    };
    manager.submit(command, 200).unwrap();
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
                revision: None,
                payload: note,
            };
            manager.submit(command, 210)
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
/// the stall lets the task end (review WC-C-002).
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
