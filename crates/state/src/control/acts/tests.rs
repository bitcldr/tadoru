//! The two writes of an act, and what a failure of each leaves.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use tadoru_core::{Acting, UnixSeconds, WayIn};

use super::{ActAction, ActOutcome, NewAct};
use crate::control::{ControlStore, MAX_TEXT};
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);
const LATER: UnixSeconds = UnixSeconds::new(1_005);

fn store() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// The row `seq`, for a test that began no act.
pub(in crate::control) fn act_id(seq: i64) -> super::ActId {
    super::ActId(seq)
}

fn alice() -> Acting {
    let client = "2001:db8::7".parse().unwrap();
    Acting::session("a-1", "alice", "s-1", Some(client))
}

fn act<'a>(action: ActAction, by: &'a Acting) -> NewAct<'a> {
    NewAct {
        action,
        object: Some("ads"),
        detail: Some("the detail"),
        by,
        now: NOW,
    }
}

/// The row stands before the act, with who does it, and gets its end once. Break: write the row at the
/// end, or let a second end replace the first.
#[test]
fn an_act_has_its_row_before_it_runs_and_one_end() {
    let (_dir, store) = store();
    let by = alice();
    let id = store
        .begin_act(&act(ActAction::ListRefresh, &by))
        .unwrap()
        .unwrap();
    let begun = store.acts(10).unwrap().remove(0);
    assert_eq!(begun.outcome, ActOutcome::Started);
    assert_eq!((begun.at, begun.action.as_str()), (NOW, "list-refresh"));
    assert_eq!(begun.object.as_deref(), Some("ads"));
    assert_eq!(
        (begun.actor.as_str(), begun.actor_name.as_str()),
        ("a-1", "alice")
    );
    assert_eq!(begun.how, Some(WayIn::Session));
    assert_eq!(begun.credential.as_deref(), Some("s-1"));
    assert_eq!(begun.client, by.client());

    let again = act_id(id.0);
    store.end_act(id, Err("no answer"), LATER).unwrap();
    store
        .end_act(again, Ok(None), UnixSeconds::new(1_009))
        .unwrap();
    let ended = store.acts(10).unwrap();
    assert_eq!(ended.len(), 1);
    assert_eq!(
        ended[0].outcome,
        ActOutcome::Failed {
            at: LATER,
            problem: String::from("no answer")
        }
    );
    assert_eq!(ended[0].detail.as_deref(), Some("the detail"));
}

/// A write that fails stops every act but the switch of blocking. Break: widen the exception, or drop it.
#[test]
fn an_act_with_no_row_does_not_run_but_the_switch_of_blocking_does() {
    let (dir, store) = store();
    let by = alice();
    store.fail_acts_for_tests(true);
    let log = dir.path().join("the-log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::sync::Arc::new(std::fs::File::create(&log).unwrap()))
        .finish();
    let kept = tracing::subscriber::set_default(subscriber);
    for action in ActAction::ALL {
        let begun = store.begin_act(&act(action, &by));
        match action {
            ActAction::BlockingOff | ActAction::BlockingOn => assert_eq!(begun.unwrap(), None),
            _ => assert!(begun.is_err(), "{action:?} runs with no row"),
        }
    }
    drop(kept);
    let lines = std::fs::read_to_string(log).unwrap();
    assert_eq!(lines.matches("ERROR").count(), 2, "{lines}");
    for word in ["blocking-off", "blocking-on"] {
        assert_eq!(lines.matches(word).count(), 1, "{lines}");
    }
    store.fail_acts_for_tests(false);
    assert!(store.acts(10).unwrap().is_empty());
}

/// An end that does not reach the disk leaves the row at `started`, and a new open settles nothing.
/// Break: settle the rows at an open.
#[test]
fn an_end_that_is_lost_leaves_the_act_started() {
    let (dir, store) = store();
    let id = store
        .begin_act(&act(ActAction::CacheFlush, &alice()))
        .unwrap()
        .unwrap();
    store.fail_acts_for_tests(true);
    assert!(store.end_act(id, Ok(None), LATER).is_err());
    store.fail_acts_for_tests(false);
    store.close().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(store.acts(10).unwrap()[0].outcome, ActOutcome::Started);
}

/// The words are distinct, and the schema takes each. Break: give two acts one word.
#[test]
fn each_act_has_a_word_of_its_own() {
    let (_dir, store) = store();
    let by = alice();
    for action in ActAction::ALL {
        assert!(store.begin_act(&act(action, &by)).unwrap().is_some());
    }
    let mut words: Vec<_> = store
        .acts(50)
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    words.sort();
    words.dedup();
    assert_eq!(words.len(), ActAction::ALL.len());
}

/// A long detail is cut, and a long name of an object is refused, because a cut one can name something
/// else. Break: cut both.
#[test]
fn a_long_detail_is_cut_and_a_long_object_is_refused() {
    let (_dir, store) = store();
    let by = alice();
    let long = format!("a{}", "é".repeat(MAX_TEXT));
    let cut = format!("a{}", "é".repeat((MAX_TEXT - 1) / 2));
    let mut wanted = act(ActAction::CacheFlush, &by);
    wanted.detail = Some(&long);
    let id = store.begin_act(&wanted).unwrap().unwrap();
    store.end_act(id, Err(&long), LATER).unwrap();
    let row = store.acts(1).unwrap().remove(0);
    assert_eq!(row.detail.as_ref(), Some(&cut));
    assert_eq!(
        row.outcome,
        ActOutcome::Failed {
            at: LATER,
            problem: cut
        }
    );
    wanted.object = Some(&long);
    assert!(store.begin_act(&wanted).is_err());
    assert_eq!(store.acts(10).unwrap().len(), 1);
}

/// The schema refuses what no write makes: a longer text, an end with no time, and an unknown outcome.
/// Break: drop a `CHECK`.
#[test]
fn the_schema_holds_the_rules_of_a_row() {
    let (dir, store) = store();
    store.close().unwrap();
    let connection = Connection::open(dir.path().join(FILE)).unwrap();
    let insert = |detail: &str, outcome: &str, finished: Option<i64>| {
        connection.execute(
            "INSERT INTO acts (at, action, detail, outcome, finished_at, actor, actor_name, how)
             VALUES (1, 'cache-flush', ?1, ?2, ?3, 'a', 'a', 'session')",
            rusqlite::params![detail, outcome, finished],
        )
    };
    assert!(insert("ok", "done", Some(2)).is_ok());
    assert!(insert(&"x".repeat(4_097), "done", Some(2)).is_err());
    assert!(insert("ok", "done", None).is_err());
    assert!(insert("ok", "started", Some(2)).is_err());
    assert!(insert("ok", "over", Some(2)).is_err());
}

/// The variable that makes [`a_child_begins_an_act_and_dies`] run: the state root that it opens.
const CHILD: &str = "TADORU_TEST_ACT_CHILD";

/// Where [`a_crash_between_the_two_writes_leaves_the_act_started`] says: begin an act and end the
/// process with no clean-up. Run as a test of its own, it does nothing.
#[test]
fn a_child_begins_an_act_and_dies() {
    let Some(root) = std::env::var_os(CHILD) else {
        return;
    };
    let store = ControlStore::open(std::path::Path::new(&root)).unwrap();
    let begun = store.begin_act(&act(ActAction::CacheFlush, &alice()));
    assert!(begun.unwrap().is_some());
    // With no core, for which the test would wait.
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).unwrap();
    std::process::abort();
}

/// A process that dies between the two writes leaves the row, with an end that is not known. Break:
/// keep the row in memory until the end.
#[test]
fn a_crash_between_the_two_writes_leaves_the_act_started() {
    let (dir, store) = store();
    store.close().unwrap();
    let ended = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "control::acts::tests::a_child_begins_an_act_and_dies",
            "--test-threads=1",
        ])
        .env(CHILD, dir.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!ended.success(), "the child died");
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let acts = store.acts(10).unwrap();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].outcome, ActOutcome::Started);
}
