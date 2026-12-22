//! The decision of a settle and its acts, on a real state root and a real ledger.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use config::command::{Facts, Pointer, Row};
use tadoru_core::{CommandId, Revision, Secret};

use super::*;
use crate::secrets::files::Step;
use crate::secrets::files::hooks::When;
use crate::secrets::stage::tests::Node;
use crate::secrets::stage::{RECORD, Record, Transaction};

thread_local! {
    /// What a test of this thread runs between the read of the file in force and the act.
    static BEFORE_THE_ACT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread once, between the read of the decision and its act.
pub(super) fn before_the_act() {
    if let Some(hook) = BEFORE_THE_ACT.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// Settle the stage of `node`, with no listeners and no hold of `prune.lock`.
fn settle(node: &Node) -> Settled {
    Settling {
        files: &node.files,
        book: &node.book,
        listeners: None,
    }
    .settle(&node.manager, None)
    .unwrap()
}

/// The facts of a settle, for the table.
fn facts(pointer: Pointer, file: Option<&str>, row: Row, serving: Option<u64>) -> Facts {
    Facts {
        pointer,
        pkcs12_file: file.map(PathBuf::from),
        row,
        serving_other: serving.map(Revision::new),
        stale: None,
    }
}

/// The decision takes its rows in order, the first that holds deciding. Pointer A with the row
/// activated at R gives row 6, and pointer R gives row 8. Break: one per row, such as promote where
/// the row is `staged`, or no row 6.
#[test]
fn the_decision_takes_its_rows_in_order() {
    let record = Record {
        transaction: Transaction::new(),
        command: CommandId::new("pair").unwrap(),
        path: PathBuf::from("/srv/b.p12"),
    };
    let stage = OnDisk::Stage {
        record: record.clone(),
        value: Secret::new("other"),
    };
    let spent = OnDisk::Spent {
        record: record.clone(),
    };
    let b = Some("/srv/b.p12");
    let synced = |revision| Pointer::Synced(Revision::new(revision));
    let decide_with = |found: &OnDisk, book: &Staging, facts: &Facts, opens: Opens| {
        decide(found, book, facts, |_, _| opens)
    };
    let none = Staging::None;
    let activated = |revision| Row::Activated(Revision::new(revision));
    let cases: Vec<(&str, &OnDisk, Staging, Facts, Opens, Decision)> = vec![
        (
            "row 0",
            &stage,
            Staging::Promoting {
                path: record.path.clone(),
                unlinked_unsynced: true,
            },
            facts(synced(3), b, activated(3), None),
            Opens::Stage,
            Decision::SyncUnlinked,
        ),
        (
            "row 1",
            &spent,
            none.clone(),
            facts(synced(3), b, activated(3), None),
            Opens::Stage,
            Decision::FinishSpent,
        ),
        (
            "row 2, not synced",
            &stage,
            none.clone(),
            facts(
                Pointer::Unsynced {
                    revision: Revision::new(3),
                    problem: String::from("eio"),
                },
                b,
                activated(3),
                None,
            ),
            Opens::Stage,
            Decision::Keep(Kept::Disk(String::from("eio"))),
        ),
        (
            "row 2, ledger",
            &stage,
            none.clone(),
            facts(synced(3), b, Row::Unread(String::from("locked")), None),
            Opens::Stage,
            Decision::Keep(Kept::Disk(String::from("locked"))),
        ),
        (
            "row 3",
            &stage,
            none.clone(),
            facts(synced(3), b, activated(3), Some(2)),
            Opens::Stage,
            Decision::Keep(Kept::Serving),
        ),
        (
            "row 4, staged",
            &stage,
            none.clone(),
            facts(synced(2), Some("/srv/a.p12"), Row::Staged, None),
            Opens::Stage,
            Decision::Keep(Kept::Landing),
        ),
        (
            "row 4, received",
            &stage,
            none.clone(),
            facts(synced(2), None, Row::Received, None),
            Opens::Stage,
            Decision::Keep(Kept::Landing),
        ),
        (
            "row 5, none",
            &stage,
            none.clone(),
            facts(synced(2), b, Row::None, None),
            Opens::Stage,
            Decision::Remove(Removed::NotLanded),
        ),
        (
            "row 5, failed",
            &stage,
            none.clone(),
            facts(synced(2), b, Row::Failed, None),
            Opens::Stage,
            Decision::Remove(Removed::NotLanded),
        ),
        (
            "row 6",
            &stage,
            none.clone(),
            facts(synced(2), Some("/srv/a.p12"), activated(3), None),
            Opens::Stage,
            Decision::Remove(Removed::OldPointer),
        ),
        (
            "row 7",
            &stage,
            none.clone(),
            facts(synced(4), Some("/srv/c.p12"), activated(3), None),
            Opens::Stage,
            Decision::Remove(Removed::Superseded),
        ),
        (
            "row 8",
            &stage,
            none.clone(),
            facts(synced(3), b, activated(3), None),
            Opens::Stage,
            Decision::Promote(Revision::new(3)),
        ),
        (
            "row 8, a later revision of the file",
            &stage,
            none.clone(),
            facts(synced(5), b, activated(3), None),
            Opens::Stage,
            Decision::Promote(Revision::new(5)),
        ),
        (
            "row 9",
            &stage,
            none.clone(),
            facts(synced(3), b, activated(3), None),
            Opens::InPlace,
            Decision::Remove(Removed::FileChanged),
        ),
        (
            "row 10",
            &stage,
            none.clone(),
            facts(synced(3), b, activated(3), None),
            Opens::Neither,
            Decision::Keep(Kept::NeitherOpens),
        ),
        (
            "none",
            &OnDisk::None,
            none.clone(),
            facts(synced(3), b, Row::NotAsked, None),
            Opens::Stage,
            Decision::Nothing,
        ),
    ];
    for (row, found, book, facts, opens, decision) in cases {
        assert_eq!(decide_with(found, &book, &facts, opens), decision, "{row}");
    }
    let words = Arc::<str>::from("secrets/node/x: wrong mode");
    assert_eq!(
        decide_with(
            &OnDisk::Unreadable(Arc::clone(&words)),
            &none,
            &facts(synced(3), b, activated(3), None),
            Opens::Stage
        ),
        Decision::Keep(Kept::Unreadable(words)),
        "row 1b"
    );
}

/// The settle on a real ledger: the command of the stage in force with its file promotes, the
/// staged value is the password on the disk and in the book, and no file of the stage is left.
/// Break: promote with no read of the file in force (`opens`).
#[test]
fn a_settle_promotes_where_the_command_is_in_force_with_its_file() {
    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    node.staged("secret", "pair", &new, "other");
    let revision = node.name("pair", &new);
    assert_eq!(settle(&node), Settled::Promoted(revision));
    assert_eq!(node.on_disk().as_deref(), Some("other"));
    assert_eq!(node.in_book().as_deref(), Some("other"));
    assert!(matches!(node.book.load().staging, Staging::None));
    assert_eq!(node.stage_names(), Vec::<String>::new());
    assert_eq!(settle(&node), Settled::Nothing);
}

/// The settle removes a stage whose command never landed, keeps one whose file in force opens with
/// neither password, and removes one whose file opens with the password in place alone. Break:
/// remove where neither opens.
#[test]
fn a_settle_removes_or_keeps_by_the_file_in_force() {
    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    node.staged("secret", "never", &new, "other");
    assert_eq!(settle(&node), Settled::Removed(Removed::NotLanded));
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
    assert_eq!(node.stage_names(), Vec::<String>::new());

    let mut node = Node::new();
    let neither = node.p12("p256-canary-a.p12");
    node.staged("secret", "pair", &neither, "other");
    node.name("pair", &neither);
    assert_eq!(settle(&node), Settled::Kept(Kept::NeitherOpens));
    assert_eq!(node.stage_names().len(), 2);
    let Staging::Staged(stage) = &node.book.load().staging else {
        panic!("not kept in the book");
    };
    assert!(
        stage.activated_at.is_some(),
        "kept with the revision of its command"
    );

    let mut node = Node::new();
    let changed = node.p12("p256.p12");
    node.staged("secret", "pair", &changed, "other");
    node.name("pair", &changed);
    assert_eq!(settle(&node), Settled::Removed(Removed::FileChanged));
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
}

/// A fault at each sync of a promote after its rename: the book and the disk hold the new
/// password, the book says promoting, and the next settle finishes it. A fault on the sync after
/// the record went leaves the disk with no stage, and the book promoting with
/// `unlinked_unsynced`, which counts as kept, until a settle syncs `node/`. A rename that fails
/// and did not take keeps the stage, with the revision of its command. Break: keep the password of
/// before in the book after the rename, or clear `promoting` with no sync.
#[test]
fn a_promote_that_does_not_finish_keeps_the_new_password() {
    for step in [
        Step::SyncNode,
        Step::SyncSecrets,
        Step::SyncRoot,
        Step::UnlinkRecord,
        Step::SyncUnlinked,
    ] {
        let mut node = Node::new();
        let new = node.p12("p256-other.p12");
        node.staged("secret", "pair", &new, "other");
        node.name("pair", &new);
        node.files.faults.fail(step, When::Before);
        assert!(matches!(settle(&node), Settled::Uncertain(_)), "{step:?}");
        assert_eq!(node.on_disk().as_deref(), Some("other"), "{step:?}");
        assert_eq!(node.in_book().as_deref(), Some("other"), "{step:?}");
        let unlinked = step == Step::SyncUnlinked;
        assert!(
            matches!(&node.book.load().staging, Staging::Promoting { unlinked_unsynced, .. } if *unlinked_unsynced == unlinked),
            "{step:?}"
        );
        assert!(node.book.load().staging.kept());
        // Still failing: the state holds.
        assert!(matches!(settle(&node), Settled::Uncertain(_)), "{step:?}");
        assert!(node.book.load().staging.kept(), "{step:?}");
        node.files.faults.clear();
        assert_eq!(settle(&node), Settled::Nothing, "{step:?}");
        assert!(
            matches!(node.book.load().staging, Staging::None),
            "{step:?}"
        );
        assert_eq!(node.stage_names(), Vec::<String>::new(), "{step:?}");
        assert_eq!(node.on_disk().as_deref(), Some("other"), "{step:?}");
    }

    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    node.staged("secret", "pair", &new, "other");
    let revision = node.name("pair", &new);
    node.files.faults.fail(Step::Promote, When::Before);
    assert!(matches!(settle(&node), Settled::Uncertain(_)));
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
    assert_eq!(node.stage_names().len(), 2);
    let Staging::Staged(stage) = &node.book.load().staging else {
        panic!("the stage is not kept");
    };
    assert_eq!(stage.activated_at, Some(revision));
    node.files.faults.clear();
    assert_eq!(settle(&node), Settled::Promoted(revision));
}

/// A removal unlinks the record before the value, with a sync between, so a crash between them
/// leaves a value of no record. Break: unlink the value first in `remove_stage`.
#[test]
fn a_removal_unlinks_the_record_before_the_value() {
    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    let record = node.staged("secret", "never", &new, "other");
    let at = node.node();
    let value_name = record.transaction.value_name();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let noted = Arc::clone(&seen);
    node.files.faults.after_step(Step::UnlinkRecord, move || {
        *noted.lock().unwrap() = Some((at.join(&value_name).exists(), at.join(RECORD).exists()));
    });
    assert_eq!(settle(&node), Settled::Removed(Removed::NotLanded));
    assert_eq!(*seen.lock().unwrap(), Some((true, false)));
}

/// An unreadable stage stays with both files, and its words name the file and its fault. Break:
/// remove an unreadable stage.
#[test]
fn an_unreadable_stage_stays_whole() {
    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    let record = node.staged("secret", "never", &new, "other");
    let value = node.node().join(record.transaction.value_name());
    std::fs::set_permissions(&value, std::fs::Permissions::from_mode(0o640)).unwrap();
    let Settled::Kept(Kept::Unreadable(words)) = settle(&node) else {
        panic!("not kept as unreadable");
    };
    assert!(words.contains(&record.transaction.value_name()), "{words}");
    assert_eq!(node.stage_names().len(), 2);
}

/// A start settles with `prune.lock` held. Where the file is missing it keeps the stage, and where
/// a backup holds the share it waits, and a stop ends the wait. Break: settle with no lock where
/// the file is missing.
#[test]
fn a_start_settles_under_prune_lock() {
    let mut node = Node::new();
    let new = node.p12("p256-other.p12");
    node.staged("secret", "pair", &new, "other");
    node.name("pair", &new);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (listeners, _stopping) = crate::listeners::Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let state_root = node.dir.path().join("state");
    let settle = |node: &Node, stop: &mut dyn FnMut() -> Option<&'static str>| {
        crate::secrets::settle_at_start(&node.files, &node.book, &listeners, &node.manager, stop)
    };
    assert_eq!(settle(&node, &mut || None), Ok(()));
    assert_eq!(node.stage_names().len(), 2, "no lock file, no settle");

    state::prune_lock::PruneLock::make(&state_root).unwrap();
    let share = state::prune_lock::PruneLock::share(&state_root).unwrap();
    let mut tries = 0;
    let stopped = settle(&node, &mut || {
        tries += 1;
        (tries == 2).then_some("stop")
    });
    assert_eq!(stopped, Err("stop"));
    assert_eq!(node.stage_names().len(), 2);
    drop(share);
    assert_eq!(settle(&node, &mut || None), Ok(()));
    assert_eq!(node.stage_names(), Vec::<String>::new());
    assert_eq!(node.on_disk().as_deref(), Some("other"));
}

/// The file at the path of a stage opens with the password in place alone, so the read decides
/// row 9, a removal. Before the act, a rotation puts at the path a file that only the staged
/// password opens. The removal would leave that file with no password: the settle keeps the stage,
/// and the next settle promotes it. The same holds for a promote whose file is swapped for one that
/// only the password in place opens. Break: act on the decision with no check of the file that
/// the read judged.
#[test]
fn a_file_swapped_between_the_read_and_the_act_keeps_the_stage() {
    let mut node = Node::new();
    let path = node.p12("p256.p12");
    node.staged("secret", "pair", &path, "other");
    node.name("pair", &path);
    let swapped = path.clone();
    BEFORE_THE_ACT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let bytes = crate::certificates::testing::fixture("p256-other.p12");
            let next = swapped.with_extension("next");
            std::fs::write(&next, bytes).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::rename(&next, &swapped).unwrap();
        }));
    });
    assert_eq!(settle(&node), Settled::Kept(Kept::Moved));
    assert_eq!(node.stage_names().len(), 2);
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
    assert!(matches!(settle(&node), Settled::Promoted(_)));
    assert_eq!(node.on_disk().as_deref(), Some("other"));

    let mut node = Node::new();
    let path = node.p12("p256-other.p12");
    node.staged("secret", "pair", &path, "other");
    node.name("pair", &path);
    let swapped = path.clone();
    BEFORE_THE_ACT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let bytes = crate::certificates::testing::fixture("p256.p12");
            let next = swapped.with_extension("next");
            std::fs::write(&next, bytes).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::rename(&next, &swapped).unwrap();
        }));
    });
    assert_eq!(settle(&node), Settled::Kept(Kept::Moved));
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
    assert_eq!(settle(&node), Settled::Removed(Removed::FileChanged));
    assert_eq!(node.on_disk().as_deref(), Some("secret"));
}

/// With the server stopped, a `set` of a value that opens a file that neither password opened goes
/// through, and the file at the path is then replaced by hand before the removal of the stage: the
/// removal says that the value is written and that the stage stays, and the stage stays. Break:
/// say that nothing changed there.
#[test]
fn an_offline_removal_after_a_moved_file_says_the_write_and_keeps_the_stage() {
    let mut node = Node::new();
    let path = node.p12("p256.p12");
    node.staged("secret", "pair", &path, "other");
    node.name("pair", &path);
    let third = crate::certificates::testing::fixture("p256-canary-a.p12");
    std::fs::write(&path, third).unwrap();
    let value = Secret::new("canary-a-7f3e9b21d4c6");
    let hold = crate::secrets::settle_offline(&node.files, &node.manager, Some(&value), || {})
        .unwrap_or_else(|refused| panic!("{refused}"));
    let next = path.with_extension("next");
    std::fs::write(&next, crate::certificates::testing::fixture("p256.p12")).unwrap();
    std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&next, &path).unwrap();
    let warned = hold.replaced(&node.files).unwrap_err();
    assert!(
        warned
            .starts_with("the value is written, and the staged password of tls_pkcs12_file stays"),
        "{warned}"
    );
    assert!(!warned.contains("Nothing changed"), "{warned}");
    assert_eq!(node.stage_names().len(), 2);
}
