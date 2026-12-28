//! The tests of how the command of an upload stands, against a real write path in a `tempfile`
//! directory. The batches are written out by hand: the build of the batch of an upload comes with
//! its own tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::http::StatusCode;
use blocklist::SourceId;
use config::{Command, CommandId, ConfigManager, Payload};

use super::*;
use crate::list_upload::identity::{Asked, ListText, identity_of};

const LIST: &str = "blocklists/home.txt";

fn later() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(20)
}

/// The identity of an upload of `body` to source `home`, with no action and no accept.
fn identity(body: &str) -> Payload {
    let asked = Asked {
        source: SourceId::new("home").unwrap(),
        action: None,
        accept: None,
    };
    identity_of(&asked, &ListText::new(String::from(body)))
}

/// The id of the key `k` of the caller `1` for `identity`, as `routes::keyed_id` makes it.
fn keyed(identity: &Payload) -> CommandId {
    config::command_id_for_key("api", "1:k", identity)
}

/// The list file of the upload of `body`, made or replaced as the running revision says.
fn list(manager: &ConfigManager, body: &str) -> Payload {
    let running = manager.generations().current().unwrap().unwrap();
    let path = PathBuf::from(LIST);
    let content = String::from(body);
    match manager.file_of(running, &path).unwrap() {
        Some(_) => Payload::ReplaceFile { path, content },
        None => Payload::CreateFile { path, content },
    }
}

/// The command of a request that asks for the answer of `id` again.
fn ask(id: CommandId) -> Command {
    command(id, Payload::Adopt)
}

fn command(id: CommandId, payload: Payload) -> Command {
    Command {
        id,
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

/// Another change, with an id of its own, so the revision moves.
fn other_change(manager: &ConfigManager, name: &str) -> u64 {
    let payload = Payload::CreateFile {
        path: PathBuf::from(format!("blocklists/{name}.txt")),
        content: String::from("other.example\n"),
    };
    let id = CommandId::new(format!("test:{name}")).unwrap();
    (manager
        .submit(command(id, payload), UnixSeconds::new(200))
        .unwrap()
        .revision)
        .value()
}

fn current(manager: &ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

fn landed_of(answer: Result<Landed, Problem>) -> Landed {
    match answer {
        Ok(landed) => landed,
        Err(problem) => panic!("an outcome, and not {problem:?}"),
    }
}

fn problem_of(answer: Result<Landed, Problem>) -> Problem {
    match answer {
        Err(problem) => problem,
        Ok(landed) => panic!("a problem, and not {landed:?}"),
    }
}

/// A keyed upload that landed answers its first revision and id, also after other revisions; the
/// request with no key reads no ledger, and another text under the key is no repeat.
#[tokio::test]
async fn a_landed_upload_answers_its_first_revision_after_others_land() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    assert!(
        repeat(
            &manager,
            Some(ask(id.clone())),
            later(),
            Act::Upload,
            Problem::in_full
        )
        .await
        .is_none()
    );
    let base = current(&manager);
    let first = manager
        .submit_on(
            command(id.clone(), list(&manager, "a.example\n")),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(first.revision, base + 1);
    other_change(&manager, "later");
    assert_eq!(current(&manager), base + 2);

    let found = repeat(
        &manager,
        Some(ask(id)),
        later(),
        Act::Upload,
        Problem::in_full,
    )
    .await
    .unwrap();
    assert_eq!(landed_of(found), Landed::Repeat(Repeated { first }));
    assert!(
        repeat(&manager, None, later(), Act::Upload, Problem::in_full)
            .await
            .is_none()
    );
    let other = keyed(&identity("b.example\n"));
    assert!(
        repeat(
            &manager,
            Some(ask(other)),
            later(),
            Act::Upload,
            Problem::in_full
        )
        .await
        .is_none()
    );
}

/// A refusal recorded under the key answers `409 already-refused` with its words.
#[tokio::test]
async fn a_refused_upload_under_its_key_answers_already_refused() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let refusal = command(id.clone(), identity("a.example\n"));
    let base = current(&manager);
    manager
        .refuse_on(
            Some(&refusal),
            None,
            None,
            "the list holds no rule",
            Revision::new(base),
            UnixSeconds::new(200),
        )
        .unwrap();
    let problem = problem_of(
        repeat(
            &manager,
            Some(ask(id)),
            later(),
            Act::Upload,
            Problem::in_full,
        )
        .await
        .unwrap(),
    );
    assert_eq!(problem.status, 409);
    assert_eq!(problem.kind, "/problems/already-refused");
    assert_eq!(problem.detail, "the list holds no rule");
}

/// A deadline that passed reads no ledger and answers `503 ledger-unread`, also for a key whose
/// command landed (control: the same key in time answers the repeat).
#[tokio::test]
async fn a_deadline_that_passed_answers_ledger_unread() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let base = current(&manager);
    manager
        .submit_on(
            command(id.clone(), list(&manager, "a.example\n")),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    let past = tokio::time::Instant::now();
    let problem = problem_of(
        repeat(
            &manager,
            Some(ask(id.clone())),
            past,
            Act::Upload,
            Problem::in_full,
        )
        .await
        .unwrap(),
    );
    assert_eq!(problem.status, 503);
    assert_eq!(problem.kind, "/problems/ledger-unread");
    let found = repeat(
        &manager,
        Some(ask(id)),
        later(),
        Act::Upload,
        Problem::in_full,
    )
    .await
    .unwrap();
    assert!(matches!(landed_of(found), Landed::Repeat(_)));
}

/// A try of the key that lands after the look and before this submit comes back from the submit
/// as a repeat, not as an answer of its own.
#[tokio::test]
async fn a_repeat_that_lands_between_the_look_and_the_submit_is_a_repeat() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let base = current(&manager);
    assert!(
        repeat(
            &manager,
            Some(ask(id.clone())),
            later(),
            Act::Upload,
            Problem::in_full
        )
        .await
        .is_none()
    );
    let batch = list(&manager, "a.example\n");
    // The first try lands while this one checks its list.
    let first = manager
        .submit_on(
            command(id.clone(), batch.clone()),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    let this = manager.submit_on(
        command(id, batch),
        Revision::new(base),
        false,
        UnixSeconds::new(200),
    );
    assert_eq!(
        landed_of(applied(
            Sent::Keyed,
            this,
            base,
            Act::Upload,
            Problem::in_full
        )),
        Landed::Repeat(Repeated {
            first: first.clone()
        })
    );
    assert_eq!(
        landed_of(applied(
            Sent::Keyed,
            Ok(first.clone()),
            base,
            Act::Upload,
            Problem::in_full
        )),
        Landed::Applied(first)
    );
}

/// The same race, where this try refuses the upload: the record of the refusal finds the command
/// of the key landed, and the answer is the repeat.
#[tokio::test]
async fn a_repeat_that_lands_between_the_look_and_the_refusal_is_a_repeat() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let base = current(&manager);
    let first = manager
        .submit_on(
            command(id.clone(), list(&manager, "a.example\n")),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    let refusal = command(id, identity("a.example\n"));
    let recorded = manager.refuse_on(
        Some(&refusal),
        None,
        None,
        "refused",
        Revision::new(base),
        UnixSeconds::new(200),
    );
    let unusable = Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "list-unusable", "t", "d");
    match refused(
        recorded,
        unusable.clone(),
        base,
        Act::Upload,
        Problem::in_full,
    ) {
        Ok(landed) => assert_eq!(landed, Landed::Repeat(Repeated { first })),
        Err(other) => panic!("a repeat, and not {other:?}"),
    }
    // The control: a refusal that stands is the answer.
    match refused(Ok(()), unusable, base, Act::Upload, Problem::in_full) {
        Err(Refusal::Stands(answer)) => assert_eq!(answer.kind, "/problems/list-unusable"),
        other => panic!("the refusal, and not {other:?}"),
    }
}

/// A revision that moved after the route read `base` is the `409` of the upload, for the submit
/// and for the record of a refusal, and never a read again. A repeat comes
/// first: a key that landed answers its repeat against the old base.
#[tokio::test]
async fn a_moved_base_is_the_conflict_of_the_upload() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let base = current(&manager);
    other_change(&manager, "between");
    let id = config::command_id("api", &identity("a.example\n"), Revision::new(base));
    let sent = manager.submit_without_key(
        command(id, list(&manager, "a.example\n")),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    let problem = problem_of(applied(
        Sent::Unkeyed,
        sent,
        base,
        Act::Upload,
        Problem::in_full,
    ));
    assert_eq!(problem.status, 409);
    assert_eq!(problem.kind, "/problems/stale-revision");
    assert_eq!(
        problem.detail,
        format!(
            "revision {base}, which the upload read, no longer runs: the configuration changed \
             while the list was checked, and nothing of this upload was written. Read the sources \
             again, and send the upload again"
        )
    );
    assert_eq!(current(&manager), base + 1);
    let keyed_refusal = command(keyed(&identity("a.example\n")), identity("a.example\n"));
    let recorded = manager.refuse_on(
        Some(&keyed_refusal),
        None,
        None,
        "refused",
        Revision::new(base),
        UnixSeconds::new(200),
    );
    let refusal = Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "list-unusable", "t", "d");
    match refused(recorded, refusal, base, Act::Upload, Problem::in_full) {
        Err(Refusal::Problem(problem)) => assert_eq!(problem.status, 409),
        other => panic!("the 409 of a moved base, and not {other:?}"),
    }

    // A key that landed, then a revision after it: the old base answers the repeat.
    let landed_base = current(&manager);
    let id = keyed(&identity("c.example\n"));
    let first = manager
        .submit_on(
            command(id.clone(), list(&manager, "c.example\n")),
            Revision::new(landed_base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    other_change(&manager, "after");
    let again = manager.submit_on(
        command(id, list(&manager, "c.example\n")),
        Revision::new(landed_base),
        false,
        UnixSeconds::new(200),
    );
    assert_eq!(
        landed_of(applied(
            Sent::Keyed,
            again,
            landed_base,
            Act::Upload,
            Problem::in_full
        )),
        Landed::Repeat(Repeated { first })
    );
}

/// With no key, the batch that writes what runs is `Unchanged` from the applier, against the base
/// that it checked, with no new revision. Another text is a revision.
#[tokio::test]
async fn the_same_text_with_no_key_is_unchanged_under_the_lock() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    other_change(&manager, "home");
    let base = current(&manager);
    // `home` already holds `other.example\n`.
    let same = Payload::ReplaceFile {
        path: PathBuf::from(LIST),
        content: String::from("other.example\n"),
    };
    let id = config::command_id("api", &identity("other.example\n"), Revision::new(base));
    let sent = manager.submit_without_key(
        command(id, same),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    assert_eq!(
        landed_of(applied(
            Sent::Unkeyed,
            sent,
            base,
            Act::Upload,
            Problem::in_full
        )),
        Landed::Unchanged(NoChange { revision: base })
    );
    assert_eq!(current(&manager), base);

    let changed = Payload::ReplaceFile {
        path: PathBuf::from(LIST),
        content: String::from("new.example\n"),
    };
    let id = config::command_id("api", &identity("new.example\n"), Revision::new(base));
    let sent = manager.submit_without_key(
        command(id, changed),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    match applied(Sent::Unkeyed, sent, base, Act::Upload, Problem::in_full) {
        Ok(Landed::Applied(applied)) => assert_eq!(applied.revision, base + 1),
        other => panic!("a new revision, and not {other:?}"),
    }
}

/// The same text against a base whose file another command replaced after the snapshot is the
/// `409` of a moved base, and not `Unchanged`.
#[tokio::test]
async fn a_replacement_after_the_snapshot_is_a_conflict_and_not_unchanged() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    other_change(&manager, "home");
    let base = current(&manager);
    let replaced = Payload::ReplaceFile {
        path: PathBuf::from(LIST),
        content: String::from("theirs.example\n"),
    };
    let theirs = CommandId::new("test:theirs").unwrap();
    manager
        .submit(command(theirs, replaced), UnixSeconds::new(200))
        .unwrap();
    let same = Payload::ReplaceFile {
        path: PathBuf::from(LIST),
        content: String::from("other.example\n"),
    };
    let id = config::command_id("api", &identity("other.example\n"), Revision::new(base));
    let sent = manager.submit_without_key(
        command(id, same),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    let problem = problem_of(applied(
        Sent::Unkeyed,
        sent,
        base,
        Act::Upload,
        Problem::in_full,
    ));
    assert_eq!(problem.kind, "/problems/stale-revision");
}

/// A base generation whose list file is damaged on disk is never answered `Unchanged`: the applier
/// holds the running generation to its record before it compares.
#[tokio::test]
async fn a_damaged_generation_is_never_unchanged() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    other_change(&manager, "home");
    let base = current(&manager);
    let copy = manager
        .generations()
        .directory(Revision::new(base))
        .join(LIST);
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "damaged.example\n").unwrap();
    // The text of the record, the same as the running list before the damage.
    let same = Payload::ReplaceFile {
        path: PathBuf::from(LIST),
        content: String::from("other.example\n"),
    };
    let id = config::command_id("api", &identity("other.example\n"), Revision::new(base));
    let sent = manager.submit_without_key(
        command(id, same),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    let answer = applied(Sent::Unkeyed, sent, base, Act::Upload, Problem::in_full);
    assert!(!matches!(answer, Ok(Landed::Unchanged(_))), "{answer:?}");
    assert_eq!(current(&manager), base);
}

/// Every other answer of the write path is its own problem, unchanged.
#[test]
fn another_error_is_the_problem_of_the_write_path() {
    let error = config::CommandError::AlreadyFailed {
        id: CommandId::new("api:x").unwrap(),
        problem: String::from("no"),
    };
    let problem = problem_of(applied(
        Sent::Keyed,
        Err(error),
        4,
        Act::Upload,
        Problem::in_full,
    ));
    assert_eq!(problem.kind, "/problems/already-refused");
    assert_eq!(problem.detail, "no");
}

/// A failure that the applier answered has a known outcome, so its `500` names no command, on the
/// path of a write and on the path of the record of a refusal. Break: a `command` on every `500`
/// of the write path.
#[test]
fn a_failure_the_applier_answered_names_no_command() {
    let storage = || {
        config::CommandError::Storage(state::StoreError::Failed {
            operation: "recording a command",
            problem: String::from("a test fails the write"),
        })
    };
    for sent in [Sent::Keyed, Sent::Unkeyed] {
        let problem = problem_of(applied(
            sent,
            Err(storage()),
            4,
            Act::Upload,
            Problem::in_full,
        ));
        assert_eq!(problem.status, 500, "{problem:?}");
        assert_eq!(problem.kind, "/problems/storage");
        assert_eq!(problem.command, None, "{problem:?}");
    }
    match refused(Err(storage()), "no", 4, Act::Upload, Problem::in_full) {
        Err(Refusal::Problem(problem)) => {
            assert_eq!(problem.status, 500, "{problem:?}");
            assert_eq!(problem.command, None, "{problem:?}");
        }
        other => panic!("the 500 of the applier, and not {other:?}"),
    }
}

/// A read of the ledger whose thread panicked answers with the task id and the word, never the
/// payload of the panic.
#[tokio::test]
async fn a_panic_of_the_read_never_carries_its_payload() {
    let panicked = tokio::task::spawn_blocking(|| panic!("the token is secret-7f3a"))
        .await
        .unwrap_err();
    let task = panicked.id();
    let problem = unjoined(&panicked, "the read of the ledger", Act::Upload);
    assert_eq!(problem.status, 500);
    // Nothing of a command was submitted, so the answer names none.
    assert_eq!(problem.command, None);
    assert_eq!(
        problem.detail,
        format!("the read of the ledger did not end: task {task} panicked")
    );
    let pending = tokio::spawn(std::future::pending::<()>());
    pending.abort();
    let cancelled = pending.await.unwrap_err();
    let task = cancelled.id();
    assert_eq!(
        unjoined(&cancelled, "the read of the ledger", Act::Upload).detail,
        format!("the read of the ledger did not end: task {task} was cancelled")
    );
}

/// A write whose thread did not end names its command in `command`, beside its words, for each act,
/// and the JSON carries it. Break: no `command`.
#[tokio::test]
async fn an_unsettled_write_names_its_command_in_its_own_member() {
    let panicked = tokio::task::spawn_blocking(|| panic!("never shown"))
        .await
        .unwrap_err();
    for act in [Act::Upload, Act::Delete, Act::Import] {
        let problem = unsettled(&panicked, "the write of the upload", "api:5e1f", act);
        assert_eq!(problem.status, 500);
        assert_eq!(problem.command.as_deref(), Some("api:5e1f"));
        assert!(
            problem.detail.contains("It is command api:5e1f"),
            "{}",
            problem.detail
        );
        let json = serde_json::to_value(&problem).unwrap();
        assert_eq!(json["command"], "api:5e1f", "{json}");
    }
}

/// With no key, an equal request against the same base that landed first is answered by the ledger,
/// before the base. Where another change landed after it, the base moved, and the answer is the
/// `409` of the upload, never `Unchanged` of a revision that no longer runs.
#[tokio::test]
async fn an_equal_request_that_landed_first_is_a_conflict_and_not_unchanged() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let base = current(&manager);
    let id = config::command_id("api", &identity("a.example\n"), Revision::new(base));
    let batch = list(&manager, "a.example\n");
    let first = manager
        .submit_without_key(
            command(id.clone(), batch.clone()),
            Some(Revision::new(base)),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(first.revision, base + 1);

    // The duplicate with no change in between: the ledger answers the first, which is not the
    // base, so the client reads again.
    let duplicate = manager.submit_without_key(
        command(id.clone(), batch.clone()),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    let problem = problem_of(applied(
        Sent::Unkeyed,
        duplicate,
        base,
        Act::Upload,
        Problem::in_full,
    ));
    assert_eq!(problem.kind, "/problems/stale-revision");

    // Another change after the first: the same answer, and nothing lands.
    other_change(&manager, "after");
    let again = manager.submit_without_key(
        command(id, batch),
        Some(Revision::new(base)),
        UnixSeconds::new(200),
    );
    let problem = problem_of(applied(
        Sent::Unkeyed,
        again,
        base,
        Act::Upload,
        Problem::in_full,
    ));
    assert_eq!(problem.kind, "/problems/stale-revision");
    assert_eq!(current(&manager), base + 2);

    // The control: read again, and the same text against the new base is unchanged.
    let now = current(&manager);
    let id = config::command_id("api", &identity("a.example\n"), Revision::new(now));
    let same = manager.submit_without_key(
        command(id, list(&manager, "a.example\n")),
        Some(Revision::new(now)),
        UnixSeconds::new(200),
    );
    let landed = landed_of(applied(
        Sent::Unkeyed,
        same,
        now,
        Act::Upload,
        Problem::in_full,
    ));
    let Landed::Unchanged(unchanged) = landed else {
        panic!("unchanged, and not {landed:?}");
    };
    assert_eq!(unchanged.revision(), now);
}

/// A command of the key that has not settled, such as one that stopped between its stage and its
/// flip, is no repeat for the look: the applier decides it under its lock.
// The crash hook of `config` exists only in a debug build with `test-support`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_unsettled_command_of_the_key_is_no_repeat_for_the_look() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let base = current(&manager);
    let batch = list(&manager, "a.example\n");
    config::crash_next_stage_for_tests(true);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_on(
            command(id.clone(), batch),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
    }));
    assert!(crashed.is_err());
    assert!(matches!(
        manager.early().repeat_of(&ask(id.clone())).unwrap(),
        Some(config::CommandError::Unfinished { .. })
    ));
    assert!(
        repeat(
            &manager,
            Some(ask(id)),
            later(),
            Act::Upload,
            Problem::in_full
        )
        .await
        .is_none()
    );
}

/// The getters give what the ledger answered.
#[tokio::test]
async fn a_repeat_gives_the_revision_and_the_command_of_the_first_try() {
    let (_dir, _state, manager, _token) = crate::testing::served();
    let id = keyed(&identity("a.example\n"));
    let base = current(&manager);
    manager
        .submit_on(
            command(id.clone(), list(&manager, "a.example\n")),
            Revision::new(base),
            false,
            UnixSeconds::new(200),
        )
        .unwrap();
    let found = landed_of(
        repeat(
            &manager,
            Some(ask(id.clone())),
            later(),
            Act::Upload,
            Problem::in_full,
        )
        .await
        .unwrap(),
    );
    let Landed::Repeat(repeated) = found else {
        panic!("a repeat, and not {found:?}");
    };
    assert_eq!(repeated.first().revision, base + 1);
    assert_eq!(repeated.first().id, id);
}
