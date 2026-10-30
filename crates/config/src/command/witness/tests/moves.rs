//! The write of a `SerialMove` (task 8d of `01-serial-witness.md`, ADR-198).

// The tests of the seams build with debug assertions alone, and their helpers with them.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::waits::{add_lab, lab_transactions, waiting};
use super::*;

/// The wall clock of the moves of a test of three steps.
#[cfg(debug_assertions)]
const CLOCK: i64 = 2_000_000_000;

/// A static zone behind its row gets its first journal from the move: one transaction from its
/// serial to the next of its row, and the zone serves it. The ledger holds a command of origin
/// `witness`, applied, which the audit shows. A second run of the queue moves nothing. The
/// control: before the run, the zone has no journal.
#[test]
fn a_static_zone_gets_its_first_journal_from_its_move() {
    let (dir, manager, live) = waiting();
    assert_eq!(lab_transactions(&dir), []);
    let moved = manager.run_serial_moves(NOW + 150);
    assert_eq!(
        moved,
        [(
            zone::ZoneId::new("lab-test").unwrap(),
            MoveOutcome::Moved {
                from: 1,
                to: 2,
                steps: 1
            }
        )]
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 2);
    assert_eq!(lab_transactions(&dir), [(1, 2)]);
    assert_eq!(manager.run_serial_moves(NOW + 160), []);
    let audit = manager.control.audit(0, 20).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| matches!(row.origin, tadoru_core::ChangeOrigin::Witness { .. }))
        .map(|row| (row.state, row.revision))
        .collect();
    assert_eq!(rows, [(tadoru_core::CommandState::Activated, None)]);
    drop(manager);
    let rows = rows_of(&dir);
    let lab = row(&rows, "lab.test").unwrap();
    assert_eq!((lab.first, lab.serial), (1, 2));
}

/// A move of three steps, where the candidate is one past its target: the row holds F = W = K -
/// (2^31 - 1) for the clock K of `unixtime`, and the zone serves K + 1, exactly 2^31 from W. The
/// plan writes K + 2^31, K - 1 and K in one command, and only K serves. The next start, with
/// nothing changed, judges `Same`: no row and no frame. The serials are written by hand.
#[cfg(debug_assertions)]
#[test]
fn a_move_of_three_steps_serves_its_target_alone() {
    let (dir, manager, _live) = serving();
    add_lab(&manager, 2_000_000_001, "unixtime", 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let (store, _) = SerialWitness::open(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = 4_147_483_649;
    held.serial = 4_147_483_649;
    store.write_row_as_is(&held).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        manager.set_wall_clock_for_tests(|| CLOCK);
    });
    replayed.unwrap();
    let moved = manager.run_serial_moves(NOW + 150);
    assert_eq!(
        moved[0].1,
        MoveOutcome::Moved {
            from: 2_000_000_001,
            to: 2_000_000_000,
            steps: 3
        }
    );
    assert_eq!(
        lab_transactions(&dir),
        [
            (2_000_000_001, 4_147_483_648),
            (4_147_483_648, 1_999_999_999),
            (1_999_999_999, 2_000_000_000)
        ]
    );
    assert_eq!(served(&live, "lab-test").0, 2_000_000_000);
    drop(manager);
    let before = rows_of(&dir);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |manager| {
        manager.set_wall_clock_for_tests(|| CLOCK);
    });
    replayed.unwrap();
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 2_000_000_000);
    assert_eq!(manager.run_serial_moves(NOW + 250), []);
    drop(manager);
    assert_eq!(rows_of(&dir), before);
    assert_eq!(lab_transactions(&dir).len(), 3);
}
