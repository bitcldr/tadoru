//! The ledger arm in the rounds of the prunes with real rows of every arm (ADR-157, ADR-163; task
//! L2b1 of `10-dynamic-updates-later.md`, review LPP-012). The arms are the real batches, given to
//! the rounds through the arms of a test, so the share of a tick, the start and the cutoff are
//! those of the server.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Instant;

use super::super::prune_rounds::{BatchFn, FAKE_ARMS, PruneEvent, PruneKind, Rounds, RoundsEnd};
use super::super::record_prune::tests::settled_key;
use super::super::updates::tests::serving_with;
use super::*;

/// A time past the 90 days of the audit for a command that came at 50.
const NOW: i64 = 50 + 90 * 86_400 + 10;

fn real(kind: PruneKind) -> Option<BatchFn> {
    Some(match kind {
        PruneKind::Window => ConfigManager::window_batch,
        PruneKind::Audit => ConfigManager::audit_batch,
        PruneKind::Ledger => ConfigManager::ledger_batch,
    })
}

/// A manager that serves `example.test`, with a gate that says `Synchronized`, and with `window`
/// rows of `record_changes` past their window, `audit` old commands of the audit that no journal
/// pins, and `ledger` updates that finished at 100.
fn backlog(window: usize, audit: u8, ledger: usize) -> (tempfile::TempDir, ConfigManager) {
    let gate = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        Instant::now(),
        std::time::Duration::ZERO,
    );
    gate.witness();
    let (dir, manager, _live) = serving_with(|manager| manager.with_clock(Arc::new(gate)));
    for index in 0..window {
        let mut key = [0x30; 16];
        key[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
        settled_key(&manager, key, NOW - 2 * 86_400);
    }
    let connection = manager.control.lock_for_tests();
    connection.execute_batch("BEGIN").unwrap();
    for n in 0..audit {
        let command = state::RecordKey::new([0x40; 16]).command([n; 16]).unwrap();
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, actor, summary, state, received_at, finished_at)
                 VALUES ('{command}', 'api', 'op', 'kept', 'activated', 50, 50);
                 INSERT INTO command_zones VALUES ('{command}', 'example-test');
                 INSERT INTO journal_places VALUES ('{command}', x'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE', {n});",
                command = command.as_str()
            ))
            .unwrap();
    }
    for index in 0..ledger {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, actor, summary, state, received_at, finished_at)
                 VALUES ('update:{index:05}', 'dynamic-update', 'example-test', 'an update',
                         'activated', 100, 100)"
            ))
            .unwrap();
    }
    connection.execute_batch("COMMIT").unwrap();
    drop(connection);
    (dir, manager)
}

fn ledger_left(manager: &ConfigManager) -> i64 {
    manager
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE origin = 'dynamic-update' AND revision IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// The rounds of one tick with the real arms, at `NOW`, with a budget that never runs out of time.
fn tick(manager: &ConfigManager, start: Instant) -> Rounds {
    FAKE_ARMS.with(|fake| fake.set(Some(real)));
    let rounds = manager.prune_rounds(&|| NOW, &|| false, &|| start, 0);
    FAKE_ARMS.with(|fake| fake.set(None));
    rounds
}

fn events(given: &[(PruneKind, usize)]) -> Vec<PruneEvent> {
    given
        .iter()
        .map(|(kind, rows)| PruneEvent {
            kind: *kind,
            outcome: Ok(*rows),
            marked: Marked::default(),
        })
        .collect()
}

/// With a backlog of 600 rows of the window, 200 commands of the audit and 4,500 updates, a tick
/// runs window, audit, ledger, then window and ledger in turn, for ten batches: the ledger takes
/// four of 1,000 rows, the window five of 100, and the audit its one (ADR-163). Break: a batch of
/// the ledger past 1,000 rows.
#[test]
fn the_ledger_takes_its_share_of_a_tick() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(600, 200, 4_500);
    let rounds = tick(&manager, Instant::now());
    assert_eq!(
        rounds.events,
        events(&[
            (Window, 100),
            (Audit, 100),
            (Ledger, 1_000),
            (Window, 100),
            (Ledger, 1_000),
            (Window, 100),
            (Ledger, 1_000),
            (Window, 100),
            (Ledger, 1_000),
            (Window, 100),
        ])
    );
    assert_eq!(rounds.end, RoundsEnd::Budget);
    assert_eq!(ledger_left(&manager), 500);
}

/// Once the window and the audit are out of the tick, the ledger takes the batches that are
/// left, until a short batch puts it out too.
#[test]
fn the_ledger_takes_more_once_the_others_are_out() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(0, 0, 4_500);
    let rounds = tick(&manager, Instant::now());
    assert_eq!(
        rounds.events,
        events(&[
            (Window, 0),
            (Audit, 0),
            (Ledger, 1_000),
            (Ledger, 1_000),
            (Ledger, 1_000),
            (Ledger, 1_000),
            (Ledger, 500),
        ])
    );
    assert_eq!(rounds.end, RoundsEnd::Done);
    assert_eq!(ledger_left(&manager), 0);
}

/// The start runs one batch of the ledger, which deletes exactly 1,000 rows of a backlog of 4,500.
/// Break: a batch of the ledger past 1,000 rows.
#[test]
fn the_start_deletes_exactly_one_batch_of_the_ledger() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(0, 0, 4_500);
    FAKE_ARMS.with(|fake| fake.set(Some(real)));
    let rounds = manager.prune_at_start(&|| NOW);
    FAKE_ARMS.with(|fake| fake.set(None));
    assert_eq!(
        rounds.events,
        events(&[(Window, 0), (Audit, 0), (Ledger, 1_000)])
    );
    assert_eq!(ledger_left(&manager), 3_500);
}

/// At a tick, a row that finished 604,801 s before the clock goes, and one that finished 604,800 s
/// before it stays. Break: the cutoff taken as closed.
#[test]
fn a_tick_takes_the_rows_past_the_cutoff_alone() {
    let (_dir, manager) = backlog(0, 0, 0);
    let connection = manager.control.lock_for_tests();
    for (id, finished) in [("update:past", NOW - 604_801), ("update:at", NOW - 604_800)] {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, actor, summary, state, received_at, finished_at)
                 VALUES ('{id}', 'dynamic-update', 'example-test', 'an update', 'activated',
                         {finished}, {finished})"
            ))
            .unwrap();
    }
    drop(connection);
    let rounds = tick(&manager, Instant::now());
    let ledger: Vec<_> = rounds
        .events
        .iter()
        .filter(|event| event.kind == PruneKind::Ledger)
        .map(|event| event.outcome.clone())
        .collect();
    assert_eq!(ledger, [Ok(1)]);
    assert!(
        manager
            .control
            .get(&super::super::tests::id("update:past"))
            .unwrap()
            .is_none()
    );
    assert!(
        manager
            .control
            .get(&super::super::tests::id("update:at"))
            .unwrap()
            .is_some()
    );
}
