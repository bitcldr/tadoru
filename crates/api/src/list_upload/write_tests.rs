//! The tests of the steps of an upload that wait, against a real write path in a `tempfile`
//! directory. The route comes with its own tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;
use tadoru_core::UnixSeconds;

use axum::http::{HeaderMap, HeaderValue};
use blocklist::SourceId;

use super::hooks::{self, Act, Kind};
use super::*;
use crate::list_upload::identity::{Asked, identity_of, place_of};

fn later() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn caller() -> auth::Caller {
    auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("1"),
        name: String::from("ana"),
        role: tadoru_core::Role::Operator,
        rights: tadoru_core::rights::Rights::of_role(tadoru_core::Role::Operator),
        how: auth::How::Token,
        acting: tadoru_core::Acting::server(),
        proved: None,
    }
}

fn asked(id: &str) -> Asked {
    Asked {
        source: SourceId::new(id).unwrap(),
        action: None,
        accept: None,
    }
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.insert(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn current(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// The list file of source `a` with `body`, made or replaced as the running revision says.
fn list(manager: &config::ConfigManager, body: &str) -> Payload {
    let running = current(manager);
    let path = place_of(&SourceId::new("a").unwrap());
    let content = String::from(body);
    match manager.file_of(Revision::new(running), &path).unwrap() {
        Some(_) => Payload::ReplaceFile { path, content },
        None => Payload::CreateFile { path, content },
    }
}

/// The command of a request that asks for the answer of `id` again.
fn ask(id: config::CommandId) -> config::Command {
    config::Command {
        id,
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Adopt,
    }
}

/// The command rows of the ledger whose id is `id`.
fn rows_of(manager: &config::ConfigManager, id: &config::CommandId) -> bool {
    manager
        .early()
        .repeat_of(&ask(id.clone()))
        .unwrap()
        .is_some()
}

fn problem<T: std::fmt::Debug>(answer: Result<T, Problem>) -> Problem {
    match answer {
        Err(problem) => problem,
        Ok(value) => panic!("a problem, and not {value:?}"),
    }
}

#[tokio::test]
async fn a_body_that_is_not_text_is_a_bad_request() {
    let body = axum::body::Bytes::from_static(b"a.example\n\xff\n");
    let refused = problem(read_text(body, None, later()).await);
    assert_eq!(refused.status, 400);
    assert_eq!(refused.kind, "/problems/unreadable-body");
    let read = read_text(
        axum::body::Bytes::from_static(b"a.example\n"),
        None,
        later(),
    )
    .await
    .unwrap();
    assert_eq!(read.text().as_str(), "a.example\n");
}

/// A thread that panics is answered with its task id and fixed words: the answer does not hold
/// the text of the panic. The route test of a panic in the write
/// holds the same for the thread of the write.
#[tokio::test]
async fn a_thread_that_panics_never_puts_its_text_in_the_answer() {
    const MARKER: &str = "secret-marker-of-the-upload-7f3a";
    let body = "panics.example\n";
    hooks::on(Kind::Text, body, Act::Panic(MARKER));
    let refused = problem(read_text(axum::body::Bytes::from(body), None, later()).await);
    assert_eq!(refused.status, 500);
    assert!(
        refused
            .detail
            .starts_with("the read of the list did not end: task "),
        "{}",
        refused.detail
    );
    assert!(refused.detail.ends_with(" panicked"), "{}", refused.detail);
    assert!(!refused.detail.contains(MARKER));
    assert!(!serde_json::to_string(&refused).unwrap().contains(MARKER));
}

/// The stale check: no `If-Match` and the tag of the base pass. Another tag, and a list with no
/// tag of a record, are the `409` of a stale revision.
#[tokio::test]
async fn an_if_match_of_another_revision_is_stale() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let base = current(&manager);
    let tag = crate::entity_tag::tag_of_for_tests(&manager, base);
    let against =
        |value: &str| crate::entity_tag::against(&headers(&[("if-match", value)])).unwrap();
    assert!(
        stale(&manager, None, base, later())
            .await
            .unwrap()
            .is_none()
    );
    let own = against(&tag);
    assert!(
        stale(&manager, own.as_ref(), base, later())
            .await
            .unwrap()
            .is_none()
    );
    // The same tag against a later revision is stale.
    let other = list(&manager, "a.example\n");
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("test:later").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: other,
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let refused = stale(&manager, own.as_ref(), base + 1, later())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refused.status, 409);
    assert_eq!(refused.kind, "/problems/stale-revision");
    let bare = against("\"7\"");
    let refused = stale(&manager, bare.as_ref(), base + 1, later())
        .await
        .unwrap();
    assert_eq!(refused.unwrap().status, 409);
}

/// A read of the record that does not end by the deadline is `503 out-of-time`, at the deadline,
/// and nothing is submitted. The control: the same read let go in time passes.
#[tokio::test]
async fn a_record_read_past_the_deadline_is_out_of_time() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let first = current(&manager);
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("test:after").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: list(&manager, "a.example\n"),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    // A revision that the view of the zones does not hold, so the check reads its record.
    let base = [first, first + 1]
        .into_iter()
        .find(|revision| {
            manager
                .zones()
                .viewed_identity(Revision::new(*revision))
                .is_none()
        })
        .expect("a revision that the view does not hold");
    let tag = crate::entity_tag::tag_of_for_tests(&manager, base);
    let against = crate::entity_tag::against(&headers(&[("if-match", tag.as_str())])).unwrap();
    let (act, started, release) = hooks::hold();
    hooks::on(Kind::Record, against.as_ref().unwrap().said.clone(), act);
    let deadline = Instant::now() + Duration::from_millis(300);
    let refused = problem(stale(&manager, against.as_ref(), base, deadline).await);
    assert_eq!(refused.kind, "/problems/out-of-time");
    assert!(Instant::now() >= deadline);
    started.recv_timeout(Duration::from_secs(10)).unwrap();
    release.send(()).unwrap();
    assert_eq!(current(&manager), first + 1);
    // The control: the same read in time finds the tag of `base`.
    assert!(
        stale(&manager, against.as_ref(), base, later())
            .await
            .unwrap()
            .is_none()
    );
}

/// The files of the base, and the `409` of a base that no longer runs and whose record does not
/// read.
#[tokio::test]
async fn the_files_of_a_revision_that_runs_and_one_that_does_not() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let base = current(&manager);
    let held = held_at(&manager, base, later(), landing::Act::Upload)
        .await
        .unwrap();
    assert!(held.contains_key(&PathBuf::from("server.toml")), "{held:?}");
    let refused = problem(held_at(&manager, base + 50, later(), landing::Act::Upload).await);
    assert_eq!(refused.status, 409);
    assert_eq!(refused.kind, "/problems/stale-revision");
}

/// The batch is built on its thread and takes the text with no copy.
#[tokio::test]
async fn the_batch_is_built_by_the_deadline() {
    let root = tempfile::tempdir().unwrap();
    let blocking = settings::Blocking::from_text("", &root.path().join("blocking.toml")).unwrap();
    let request = asked("a");
    let owner = super::super::owner::owner_of(&blocking, &request.source).unwrap();
    let planned =
        super::super::batch::planned(&blocking, owner, &request, root.path(), later()).unwrap();
    let text = ListText::new(String::from("a.example\n"));
    let built = built(
        planned.clone(),
        text.clone(),
        Default::default(),
        None,
        later(),
    )
    .await
    .unwrap();
    assert!(built.created);
    let refused = problem(built_past(planned, text).await);
    assert_eq!(refused.kind, "/problems/out-of-time");
}

async fn built_past(planned: Planned, text: ListText) -> Result<Built, Problem> {
    built(planned, text, Default::default(), None, Instant::now()).await
}

/// The submit, with a key: applied, then the repeat of the key. With no key, the same text again
/// is unchanged. A base that moved is the `409` of the upload, and nothing lands.
#[tokio::test]
async fn the_submit_keeps_each_outcome_apart() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let identity = identity_of(&asked("a"), &ListText::new(String::from("a.example\n")));
    let keyed = headers(&[("idempotency-key", "k1")]);
    let ana = caller();
    let base = current(&manager);
    let request = Request {
        state: &state,
        headers: &keyed,
        identity: &identity,
        caller: &ana,
        base,
        deadline: later(),
        act: landing::Act::Upload,
        summary: None,
    };
    let first = submit(&request, list(&manager, "a.example\n"), None)
        .await
        .unwrap();
    let Landed::Applied(applied) = first else {
        panic!("applied, and not {first:?}");
    };
    assert_eq!(applied.revision, base + 1);
    let again = submit(&request, list(&manager, "a.example\n"), None)
        .await
        .unwrap();
    let Landed::Repeat(repeated) = again else {
        panic!("a repeat, and not {again:?}");
    };
    assert_eq!(repeated.first(), &applied);

    let none = HeaderMap::new();
    let now = current(&manager);
    let unkeyed = Request {
        headers: &none,
        base: now,
        ..request
    };
    let same = submit(&unkeyed, list(&manager, "a.example\n"), None)
        .await
        .unwrap();
    let Landed::Unchanged(unchanged) = same else {
        panic!("unchanged, and not {same:?}");
    };
    assert_eq!(unchanged.revision(), now);
    let stale_base = Request {
        base: now - 1,
        ..unkeyed
    };
    let refused = problem(submit(&stale_base, list(&manager, "b.example\n"), None).await);
    assert_eq!(refused.kind, "/problems/stale-revision");
    assert_eq!(current(&manager), now);
}

/// A write that outlasts the deadline answers `503 still-writing` with its command, keeps its
/// charge until the write ends, and lands.
#[tokio::test]
async fn a_write_past_the_deadline_keeps_its_charge_until_it_lands() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let identity = identity_of(&asked("a"), &ListText::new(String::from("late.example\n")));
    let keyed = headers(&[("idempotency-key", "late")]);
    let ana = caller();
    let base = current(&manager);
    let id = crate::routes::keyed_id(&keyed, &identity, &ana)
        .unwrap()
        .unwrap();
    let (act, started, release) = hooks::hold();
    hooks::on(Kind::Write, id.to_string(), act);
    let budgets = crate::guard::Budgets::default();
    let charge = crate::guard::Charge::for_test(&budgets, 16).unwrap();
    let request = Request {
        state: &state,
        headers: &keyed,
        identity: &identity,
        caller: &ana,
        base,
        deadline: Instant::now() + Duration::from_millis(300),
        act: landing::Act::Upload,
        summary: None,
    };
    let refused = problem(submit(&request, list(&manager, "late.example\n"), Some(charge)).await);
    assert_eq!(refused.kind, "/problems/still-writing");
    assert!(
        refused.detail.contains(&id.to_string()),
        "{}",
        refused.detail
    );
    assert_eq!(refused.command.as_deref(), Some(id.to_string().as_str()));
    let json = serde_json::to_value(&refused).unwrap();
    assert_eq!(json["command"], id.to_string(), "{json}");
    started.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(!budgets.large_free());
    release.send(()).unwrap();
    let freed = Instant::now() + Duration::from_secs(10);
    while !budgets.large_free() {
        assert!(Instant::now() < freed, "the charge stayed taken");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(current(&manager), base + 1);
    assert!(rows_of(&manager, &id));
}

/// The record of a keyed refusal that outlasts the deadline answers `503 still-writing` with the
/// command of the key in `command` and in its words, and the refusal is recorded once it ends.
/// Break: a `still-writing` with no `command`.
#[tokio::test]
async fn a_record_of_a_refusal_past_the_deadline_names_its_command() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let identity = identity_of(&asked("a"), &ListText::new(String::from("slow.example\n")));
    let keyed = headers(&[("idempotency-key", "slow-refusal")]);
    let ana = caller();
    let id = crate::routes::keyed_id(&keyed, &identity, &ana)
        .unwrap()
        .unwrap();
    let (act, started, release) = hooks::hold();
    hooks::on(Kind::Write, id.to_string(), act);
    let request = Request {
        state: &state,
        headers: &keyed,
        identity: &identity,
        caller: &ana,
        base: current(&manager),
        deadline: Instant::now() + Duration::from_millis(300),
        act: landing::Act::Upload,
        summary: None,
    };
    let refused = match refuse(&request, "no", "the list holds no rule").await {
        Err(Refusal::Problem(problem)) => problem,
        other => panic!("a 503, and not {other:?}"),
    };
    assert_eq!(refused.kind, "/problems/still-writing");
    assert_eq!(refused.command.as_deref(), Some(id.to_string().as_str()));
    assert!(
        refused.detail.contains(&id.to_string()),
        "{}",
        refused.detail
    );
    started.recv_timeout(Duration::from_secs(10)).unwrap();
    release.send(()).unwrap();
    let looked = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(Err(problem)) = landing::repeat(
            &manager,
            Some(ask(id.clone())),
            later(),
            landing::Act::Upload,
            Problem::in_full,
        )
        .await
            && problem.kind == "/problems/already-refused"
        {
            break;
        }
        assert!(Instant::now() < looked, "the refusal was never recorded");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The record of a refusal: with no key nothing is recorded and the refusal stands. With a key it
/// is recorded, and the look gives `409 already-refused`. A key that landed first is a repeat, and
/// a base that moved is the `409` of the upload, with a key and without.
#[tokio::test]
async fn a_refusal_stands_is_recorded_under_its_key_or_meets_a_repeat() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let identity = identity_of(&asked("a"), &ListText::new(String::from("r.example\n")));
    let ana = caller();
    let none = HeaderMap::new();
    let base = current(&manager);
    let unkeyed = Request {
        state: &state,
        headers: &none,
        identity: &identity,
        caller: &ana,
        base,
        deadline: later(),
        act: landing::Act::Upload,
        summary: None,
    };
    let stands = refuse(&unkeyed, "no", "the list holds no rule").await;
    assert!(matches!(stands, Err(Refusal::Stands("no"))), "{stands:?}");

    let keyed = headers(&[("idempotency-key", "r1")]);
    let with_key = Request {
        headers: &keyed,
        ..unkeyed
    };
    let stands = refuse(&with_key, "no", "the list holds no rule").await;
    assert!(matches!(stands, Err(Refusal::Stands("no"))), "{stands:?}");
    let id = crate::routes::keyed_id(&keyed, &identity, &ana).unwrap();
    let looked = landing::repeat(
        &manager,
        id.map(ask),
        later(),
        landing::Act::Upload,
        Problem::in_full,
    )
    .await
    .unwrap();
    let refused = problem(looked);
    assert_eq!(refused.kind, "/problems/already-refused");
    assert_eq!(refused.detail, "the list holds no rule");

    // A key whose command landed first.
    let landed_key = headers(&[("idempotency-key", "r2")]);
    let landing = Request {
        headers: &landed_key,
        ..unkeyed
    };
    let first = submit(&landing, list(&manager, "r.example\n"), None)
        .await
        .unwrap();
    let Landed::Applied(first) = first else {
        panic!("applied, and not {first:?}");
    };
    let repeat = refuse(&landing, "no", "the list holds no rule").await;
    match repeat {
        Ok(Landed::Repeat(repeated)) => assert_eq!(repeated.first(), &first),
        other => panic!("a repeat, and not {other:?}"),
    }

    // A base that moved: the `409`, with a key and without, and nothing lands.
    let now = current(&manager);
    for moved in [&none, &headers(&[("idempotency-key", "r3")])] {
        let request = Request {
            headers: moved,
            ..unkeyed
        };
        match refuse(&request, "no", "the list holds no rule").await {
            Err(Refusal::Problem(problem)) => assert_eq!(problem.kind, "/problems/stale-revision"),
            other => panic!("the 409 of a moved base, and not {other:?}"),
        }
    }
    assert_eq!(current(&manager), now);
}

/// `confirm` holds a base and an `If-Match` under the lock of the applier, and records nothing:
/// the base that runs passes, a base that moved is the `409` of the route, and an `If-Match` of a
/// revision that no longer runs is `409 stale-revision`.
#[tokio::test]
async fn confirm_holds_the_base_and_the_tag_and_records_nothing() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let identity = identity_of(&asked("a"), &ListText::new(String::from("a.example\n")));
    let ana = caller();
    let base = current(&manager);
    let tag = crate::entity_tag::header(&crate::entity_tag::tag_of(&state, base).await.unwrap());
    let tagged = headers(&[("if-match", tag.as_str())]);
    let request = Request {
        state: &state,
        headers: &tagged,
        identity: &identity,
        caller: &ana,
        base,
        deadline: later(),
        act: landing::Act::Import,
        summary: None,
    };
    confirm(&request).await.unwrap();
    let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();

    let command = config::Command {
        id: config::CommandId::new("test:moved").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: list(&manager, "b.example\n"),
    };
    manager.submit(command, UnixSeconds::new(200)).unwrap();
    let rows_after = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();

    let moved = problem(confirm(&request).await);
    assert_eq!(moved.kind, "/problems/stale-revision");
    assert!(
        moved.detail.contains("which the import read"),
        "{}",
        moved.detail
    );

    let stale = Request {
        base: base + 1,
        ..request
    };
    let refused = problem(confirm(&stale).await);
    assert_eq!(refused.kind, "/problems/stale-revision");
    assert!(
        !refused.detail.contains("which the import read"),
        "{}",
        refused.detail
    );

    let none = HeaderMap::new();
    let bare = Request {
        headers: &none,
        ..stale
    };
    confirm(&bare).await.unwrap();
    assert_eq!(rows_after, rows + 1);
    assert_eq!(
        manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
        rows_after
    );
}
