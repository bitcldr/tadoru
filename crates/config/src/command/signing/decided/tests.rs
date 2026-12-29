//! What a decision in the store keeps: the generations of both its sides, and the pointer.

use tadoru_core::UnixSeconds;

use super::*;
use crate::command::ConfigManager;
use crate::command::tests::{by_hand, roots_of};
use crate::command::witness::tests::{NOW, signed_with_an_open_decision, started, state_root};

/// A server that ran its first generation and stopped.
fn stopped() -> tempfile::TempDir {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    dir
}

fn open(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(std::sync::Arc::new(settings::live::Live::starting()))
}

fn revisions(of: &[u64]) -> BTreeSet<Revision> {
    of.iter().copied().map(Revision::new).collect()
}

/// The prune keeps the generation of a decision and the one before it, past the count, and with the
/// store open or not. The control: with no decision, the same directories go. Break: the prune
/// asks the parent chain alone.
#[test]
fn a_prune_keeps_both_generations_of_a_decision() {
    for (decides, by_file) in [(false, true), (true, true), (true, false)] {
        let dir = stopped();
        let first = open(&dir).generations.current().unwrap().unwrap();
        if decides {
            // Its generation is revision 2, which replaces revision 1.
            signed_with_an_open_decision(&dir, "example.test", "signs-2");
        }
        let manager = open(&dir);
        if !by_file {
            manager
                .witness()
                .open_witness(UnixSeconds::new(NOW + 1))
                .unwrap();
        }
        let made = if decides {
            revisions(&[1, 2])
        } else {
            revisions(&[])
        };
        let decided = manager.locked_for_tests(|locked| locked.decided_revisions());
        assert_eq!(decided.unwrap(), made);
        // The numbers 1 and 2 are taken or not by the fixture, so the rest starts after them.
        let running = manager.generations.current().unwrap().unwrap();
        assert_eq!(running, first);
        let newest = running.value() + 20;
        for revision in (1..=newest).map(Revision::new) {
            std::fs::create_dir_all(manager.generations.directory(revision)).unwrap();
        }
        manager.locked_for_tests(|locked| locked.prune_chain(running));
        let is_there = |revision| {
            let revision = Revision::new(revision);
            manager.generations.directory(revision).is_dir()
        };
        assert!(is_there(newest) && is_there(running.value()));
        assert!(!is_there(running.value() + 5), "nothing was pruned");
        assert_eq!(is_there(2), decides || running.value() == 2, "{by_file}");
    }
}

/// A store that does not read says nothing, so nothing is deleted. Break: a store that does not
/// read counts as one with no decision.
#[test]
fn a_prune_deletes_nothing_while_the_store_does_not_read() {
    let dir = stopped();
    let manager = open(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    let last = running.value() + 20;
    for revision in (1..=last).map(Revision::new) {
        std::fs::create_dir_all(manager.generations.directory(revision)).unwrap();
    }
    let file = state_root(&dir).join(state::STATE_FILE);
    rusqlite::Connection::open(file)
        .unwrap()
        .execute_batch("DROP TABLE signing_holds")
        .unwrap();
    manager
        .locked_for_tests(|locked| locked.decided_revisions())
        .unwrap_err();
    manager.locked_for_tests(|locked| locked.prune_chain(running));
    for revision in (1..=last).map(Revision::new) {
        assert!(manager.generations.directory(revision).is_dir());
    }
}

/// The checkpoint with the server stopped makes a generation, so it waits for the end of a
/// decision, also for a zone that the decision does not name. Break: it asks for its own zone alone.
#[test]
fn a_stopped_checkpoint_waits_for_an_open_decision() {
    let (dir, manager, _live) = crate::command::witness::tests::waits::waiting();
    drop(manager);
    signed_with_an_open_decision(&dir, "example.test", "signs-2");
    let refused = open(&dir)
        .stopped()
        .checkpoint_with_server_stopped(
            &zone::ZoneId::new("lab-test").unwrap(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 200),
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("the change signs-2"), "{refused}");
}

/// A store that does not say whether a decision is open refuses that checkpoint, and nothing is
/// written. Break: a store that does not read names no decision.
#[test]
fn a_stopped_checkpoint_waits_for_a_store_that_reads() {
    let (dir, manager, _live) = crate::command::witness::tests::waits::waiting();
    drop(manager);
    let manager = open(&dir);
    rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE signing_holds")
        .unwrap();
    // A look writes the state file too, so its rows are compared instead.
    let disk = || {
        let mut files = crate::command::applying::owner::tests::disk(&state_root(&dir));
        files.retain(|path, _| !path.to_string_lossy().contains(state::STATE_FILE));
        files
    };
    let running = manager.generations.current().unwrap().unwrap();
    let next = Revision::new(running.value() + 1);
    let left = || {
        (
            disk(),
            manager.control.unfinished().unwrap(),
            manager.control.by_revision(next).unwrap(),
        )
    };
    let before = left();
    let refused = manager
        .stopped()
        .checkpoint_with_server_stopped(
            &zone::ZoneId::new("lab-test").unwrap(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 200),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("does not say whether a change of signed zones is open"),
        "{refused}"
    );
    assert_eq!(left(), before);
}

/// A witness of a build before the decisions holds none, so that checkpoint goes on, and it does
/// not bring the witness up. One of an older build with the decisions, and one of a later build,
/// can hold one, so it refuses. Breaks: each older version refuses; each older version goes on; a
/// version that this build does not know names no decision.
#[test]
fn a_stopped_checkpoint_goes_on_beside_a_witness_before_the_decisions() {
    use crate::command::journal::updates::tests::{add, command, serving};
    // Far past the newest step of the part, so a new step leaves it a later build.
    const LATER_BUILD: u32 = 1_000;
    for version in [
        state::DECISIONS_SINCE - 1,
        state::DECISIONS_SINCE,
        LATER_BUILD,
    ] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let update = command("u1", add("a", 1));
        manager
            .zones()
            .submit_update(update, UnixSeconds::new(NOW + 1))
            .unwrap();
        let running = manager.generations.current().unwrap();
        drop(manager);
        let file = state_root(&dir).join(state::STATE_FILE);
        let sql = rusqlite::Connection::open(&file).unwrap();
        if version <= state::DECISIONS_SINCE {
            // What the steps after the decisions added.
            sql.execute_batch(
                "DROP TABLE signing_parent; DROP TABLE signing_servers;
                 ALTER TABLE signing_waits DROP COLUMN goal;
                 ALTER TABLE signing_waits DROP COLUMN revision;
                 ALTER TABLE served_signed DROP COLUMN zsk_since;
                 ALTER TABLE served_signed DROP COLUMN zsk;
                 ALTER TABLE served_signed DROP COLUMN brought_at;
                 ALTER TABLE served_signed DROP COLUMN brought;
                 ALTER TABLE served_signed DROP COLUMN ds_ready_at;
                 ALTER TABLE served_signed DROP COLUMN ds_ready;
                 ALTER TABLE store DROP COLUMN wait_revision;
                 DROP TABLE signing_rollovers; DROP TABLE signing_facts;
                 DROP TABLE signing_lists;
                 ALTER TABLE served_signed DROP COLUMN started;
                 ALTER TABLE signing_targets DROP COLUMN ready_key;
                 ALTER TABLE signing_targets DROP COLUMN rollover;
                 ALTER TABLE store DROP COLUMN rollover_goal",
            )
            .unwrap();
        }
        if version < state::DECISIONS_SINCE {
            sql.execute_batch(
                "DROP TABLE signing_targets; DROP TABLE signing_decisions;
                 DROP TABLE signing_waits; DROP TABLE signing_holds; DROP TABLE served_signed;
                 ALTER TABLE store DROP COLUMN last_restore;
                 ALTER TABLE store DROP COLUMN signing_lost",
            )
            .unwrap();
        }
        let part = "WHERE part = 'serials'";
        sql.execute(
            &format!("UPDATE schema_parts SET version = ?1 {part}"),
            [version],
        )
        .unwrap();
        let manager = open(&dir);
        let done = manager.stopped().checkpoint_with_server_stopped(
            &zone::ZoneId::new("example-test").unwrap(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 200),
        );
        let moved = manager.generations.current().unwrap() != running;
        if version < state::DECISIONS_SINCE {
            done.unwrap();
            assert!(moved);
        } else {
            let refused = done.unwrap_err().to_string();
            assert!(
                refused.contains("does not say whether a change of signed zones is open"),
                "{refused}"
            );
            assert!(!moved);
        }
        let stands: u32 = sql
            .query_row(
                &format!("SELECT version FROM schema_parts {part}"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stands, version, "the checkpoint migrated the witness");
    }
}
