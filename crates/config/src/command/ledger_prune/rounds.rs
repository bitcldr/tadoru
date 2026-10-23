//! The ledger arm in the rounds of the prunes with real rows of every arm (ADR-157, ADR-163,
//! ADR-166; tasks L2b1 and L2d4 of `10-dynamic-updates-later.md`, review LPP-012). The arms are
//! the real batches, given to the rounds through the arms of a test, so the share of a tick, the
//! start and the cutoff are those of the server.

#![allow(clippy::unwrap_used)]

use std::time::Instant;

use super::super::prune_rounds::{BatchFn, FAKE_ARMS, PruneEvent, PruneKind, Rounds, RoundsEnd};
use super::super::record_prune::tests::settled_key;
use super::super::updates::tests::serving_with;
use super::tests::past_hold;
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

/// A manager that serves `example.test`, with `window` rows of `record_changes` past their window,
/// `audit` old commands of the audit that no journal pins, and `ledger` updates that finished at
/// 100, stamped at `stamp` or with no stamp.
fn backlog(
    window: usize,
    audit: u8,
    ledger: usize,
    stamp: Option<i64>,
) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager, _live) = serving_with(|manager| manager);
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
    if let Some(stamp) = stamp {
        connection
            .execute(
                "UPDATE commands SET kept_from = ?1 WHERE origin = 'dynamic-update'",
                [stamp],
            )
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

/// The frame of the manager set at `NOW` and `start` by a batch of the ledger alone, which deletes
/// nothing.
fn framed(manager: &ConfigManager, start: Instant) {
    let done = manager
        .one_batch_at(ConfigManager::ledger_batch, &|| NOW, &|| start)
        .unwrap();
    assert_eq!(done.outcome, Ok(0));
}

/// The rounds of one tick with the real arms, at `NOW` and at the instant `at`, with a budget
/// that never runs out of time.
fn tick(manager: &ConfigManager, at: Instant) -> Rounds {
    FAKE_ARMS.with(|fake| fake.set(Some(real)));
    let rounds = manager.prune_rounds(&|| NOW, &|| false, &|| at, 0);
    FAKE_ARMS.with(|fake| fake.set(None));
    rounds
}

fn events(given: &[(PruneKind, usize)]) -> Vec<PruneEvent> {
    given
        .iter()
        .map(|(kind, rows)| PruneEvent {
            kind: *kind,
            outcome: Ok(*rows),
            marked: Marked {
                hold: (*kind == PruneKind::Ledger).then_some(HoldPhase::Open),
                ..Marked::default()
            },
        })
        .collect()
}

/// With a backlog of 600 rows of the window, 200 commands of the audit and 450 stamped updates
/// past the hold, a tick runs window, audit, ledger, then window and ledger in turn, for ten
/// batches: the ledger takes four of 100 rows, the window five of 100, and the audit its one
/// (ADR-163, ADR-166 point 3). Break: a delete of the ledger past 100 rows.
#[test]
fn the_ledger_takes_its_share_of_a_tick() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(600, 200, 450, Some(100));
    let start = Instant::now();
    framed(&manager, start);
    let rounds = tick(&manager, past_hold(start));
    assert_eq!(
        rounds.events,
        events(&[
            (Window, 100),
            (Audit, 100),
            (Ledger, 100),
            (Window, 100),
            (Ledger, 100),
            (Window, 100),
            (Ledger, 100),
            (Window, 100),
            (Ledger, 100),
            (Window, 100),
        ])
    );
    assert_eq!(rounds.end, RoundsEnd::Budget);
    assert_eq!(ledger_left(&manager), 50);
}

/// Once the window and the audit are out of the tick, the ledger takes the batches that are
/// left, until a batch with no more to do puts it out too. Break: a ledger batch that never says
/// more, which puts the ledger out after its first 100 deletes.
#[test]
fn the_ledger_takes_more_once_the_others_are_out() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(0, 0, 450, Some(100));
    let start = Instant::now();
    framed(&manager, start);
    let rounds = tick(&manager, past_hold(start));
    assert_eq!(
        rounds.events,
        events(&[
            (Window, 0),
            (Audit, 0),
            (Ledger, 100),
            (Ledger, 100),
            (Ledger, 100),
            (Ledger, 100),
            (Ledger, 50),
        ])
    );
    assert_eq!(rounds.end, RoundsEnd::Done);
    assert_eq!(ledger_left(&manager), 0);
}

/// The start runs one batch of the ledger, the first of the process, which sets the frame: it
/// stamps 1,000 rows of a backlog of 4,500 with no stamp, and deletes none, as the start hold says.
/// Break: a start that deletes by the time of finish.
#[test]
fn the_start_stamps_one_batch_of_the_ledger_and_deletes_nothing() {
    use PruneKind::{Audit, Ledger, Window};
    let (_dir, manager) = backlog(0, 0, 4_500, None);
    FAKE_ARMS.with(|fake| fake.set(Some(real)));
    let rounds = manager.prune_at_start(&|| NOW);
    FAKE_ARMS.with(|fake| fake.set(None));
    let mut expected = events(&[(Window, 0), (Audit, 0), (Ledger, 0)]);
    expected[2].marked.stamped = state::LEDGER_BATCH;
    expected[2].marked.hold = Some(HoldPhase::Held);
    assert_eq!(rounds.events, expected);
    assert_eq!(ledger_left(&manager), 4_500);
}

/// At a tick past the hold, a row stamped 1 s before the frame time less 7 days and 1 hour goes,
/// and one stamped at it stays. Break: the cutoff taken as closed.
#[test]
fn a_tick_takes_the_rows_past_the_cutoff_alone() {
    let (_dir, manager) = backlog(0, 0, 0, None);
    let start = Instant::now();
    framed(&manager, start);
    let at = past_hold(start);
    // The frame time at `at`, less 7 days and 1 hour: `NOW` plus one second.
    let cutoff = NOW + 1;
    let connection = manager.control.lock_for_tests();
    for (id, stamp) in [("update:past", cutoff - 1), ("update:at", cutoff)] {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, actor, summary, state, received_at, finished_at)
                 VALUES ('{id}', 'dynamic-update', 'example-test', 'an update', 'activated',
                         100, 100);
                 UPDATE commands SET kept_from = {stamp} WHERE id = '{id}'"
            ))
            .unwrap();
    }
    drop(connection);
    let rounds = tick(&manager, at);
    let ledger: Vec<_> = rounds
        .events
        .iter()
        .filter(|event| event.kind == PruneKind::Ledger)
        .map(|event| event.outcome.clone())
        .collect();
    assert_eq!(ledger, [Ok(1)]);
    let id = super::super::tests::id;
    assert!(manager.control.get(&id("update:past")).unwrap().is_none());
    assert!(manager.control.get(&id("update:at")).unwrap().is_some());
}

/// The ledger stays in a tick while its batches spend their allowance, though they delete
/// nothing: 2,500 rows with no stamp take three batches of stamps, and after a restart 2,500 stamps
/// 100 days ahead take three batches of caps, each tick ending at the short batch (review L2S-001).
/// Break: `more` read as the delete of 100 alone.
#[test]
fn the_ledger_stays_in_a_tick_while_it_stamps_or_caps() {
    use PruneKind::{Audit, Ledger, Window};
    let (dir, manager) = backlog(0, 0, 2_500, None);
    let start = Instant::now();
    let marked = |stamped: usize, capped: usize| PruneEvent {
        kind: Ledger,
        outcome: Ok(0),
        marked: Marked {
            stamped,
            capped,
            hold: Some(HoldPhase::Held),
        },
    };
    let mut expected = events(&[(Window, 0), (Audit, 0)]);
    expected.extend([marked(1_000, 0), marked(1_000, 0), marked(500, 0)]);
    let rounds = tick(&manager, start);
    assert_eq!(rounds.events, expected);
    assert_eq!(rounds.end, RoundsEnd::Done);
    let ahead = NOW + 100 * 86_400;
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET kept_from = ?1 WHERE origin = 'dynamic-update'",
            [ahead],
        )
        .unwrap();
    drop(manager);
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    // The audit of a manager that serves nothing has no configuration to read; the ledger runs.
    let ledger: Vec<PruneEvent> = tick(&manager, start)
        .events
        .into_iter()
        .filter(|event| event.kind == Ledger)
        .collect();
    assert_eq!(ledger, [marked(0, 1_000), marked(0, 1_000), marked(0, 500)]);
    assert_eq!(ledger_left(&manager), 2_500);
}
