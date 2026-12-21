//! The lists of differences of a `SerialMove` and of the lift of a wait. Each zone is padded, so a
//! list can hold a difference at all.

use std::sync::atomic::{AtomicBool, Ordering};

use dns_proto::Serial;

use super::*;
use crate::command::journal::updates::tests::generation;
use crate::command::witness::lists::DifferenceLists;
use crate::command::witness::lists::tests::{
    applies, emptied, kept, list_at, logged_debug, padded, policy, sent, serials, update_of,
    zone_files, zone_of,
};

/// `example.test`, padded, with its update policy, served at serial 3 after one update, beside
/// `lab.test`, padded, with its update policy, at serial 5. One start seeded the row of each.
fn example_at_3() -> tempfile::TempDir {
    let (dir, manager, live) = kept();
    let (meta, records) = (policy("lab.test", ""), padded("lab.test", 5));
    generation(&manager, "add-lab", zone_files("lab", &meta, &records), 110);
    let update = update_of("example.test", &[("h03", 203, true)]);
    manager
        .zones()
        .submit_update(sent("u1", "example-test", update), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(served(&live, "example-test").0, 3);
    drop(manager);
    let (manager, live) = kept_start(&dir, NOW);
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    drop((manager, live));
    dir
}

/// A start over `dir` at `now` in the order of the binary, with a manager that keeps the lists,
/// before the moves of the start run.
fn kept_start(dir: &tempfile::TempDir, now: i64) -> (Arc<ConfigManager>, Arc<Live>) {
    kept_start_armed(dir, now, Arc::new(AtomicBool::new(false)))
}

/// [`kept_start`], with a zones hook that panics once each time `armed` is set.
fn kept_start_armed(
    dir: &tempfile::TempDir,
    now: i64,
    armed: Arc<AtomicBool>,
) -> (Arc<ConfigManager>, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = Arc::new(
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live))
            .with_difference_lists(DifferenceLists::Kept)
            .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
                if armed.swap(false, Ordering::SeqCst) {
                    panic!("a zones hook that fails once");
                }
            })),
    );
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    manager.adopt(UnixSeconds::new(now)).unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(now))
        .unwrap();
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// Write the row of `example.test` in `dir` by hand, with the server stopped, at `first` and
/// `serial`.
fn example_row_at(dir: &tempfile::TempDir, first: u32, serial: u32) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    (held.first, held.serial) = (Serial::new(first), Serial::new(serial));
    store.write_row_as_is(&held).unwrap();
}

/// One update of `example.test` that adds the host `h30`.
fn update_after(manager: &ConfigManager, now: i64) {
    let update = update_of("example.test", &[("h30", 30, true)]);
    manager
        .zones()
        .submit_update(sent("u2", "example-test", update), UnixSeconds::new(now))
        .unwrap();
}

/// Whether the list of `example-test` holds a difference from `serial`.
fn since(live: &Live, serial: u32) -> bool {
    let snapshot = live.load();
    let held = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap();
    snapshot
        .zones
        .differences(held)
        .and_then(|list| list.since(Serial::new(serial)))
        .is_some()
}

/// A `SerialMove` starts the list of its zone empty at N, with the reason `move`, and the next
/// update adds one difference from N. Every other zone keeps its list, the same one, a held zone
/// too: `lab.test` takes two updates, then a third whose zones hook panics, which leaves its head
/// unsettled. The move then reads it as a held zone, and `Zones::with_zones_from` puts it back
/// without its list, which the name `Generation` gives back. The control: before the move the zone
/// is stopped with no list, and the update after it adds a difference that applies strictly.
/// Breaks: `write_move` that names no zone leaves no list, and the update then starts one empty. A
/// fresh publish that names the moved zone alone leaves `lab.test` with no list. A move that names
/// every zone `Fresh(Move)` starts it again.
#[test]
fn a_serial_move_starts_the_list_empty_with_the_reason_move() {
    let dir = example_at_3();
    example_row_at(&dir, 3, 8);
    let armed = Arc::new(AtomicBool::new(false));
    let (manager, live) = kept_start_armed(&dir, NOW + 100, Arc::clone(&armed));
    assert!(stop_in(&live, "example-test").unwrap().is_some());
    assert_eq!(serials(&live, "example-test"), None);
    for (name, last, now) in [("l1", 61, NOW + 110), ("l2", 62, NOW + 120)] {
        let update = update_of("lab.test", &[(name, last, true)]);
        manager
            .zones()
            .submit_update(sent(name, "lab-test", update), UnixSeconds::new(now))
            .unwrap();
    }
    armed.store(true, Ordering::SeqCst);
    let update = update_of("lab.test", &[("l3", 63, true)]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(sent("l3", "lab-test", update), UnixSeconds::new(NOW + 130))
    }));
    assert!(panicked.is_err());
    assert!(!serials(&live, "lab-test").unwrap().is_empty());
    let lab = list_at(&live.load().zones, "lab-test").unwrap();
    let mut moved = Vec::new();
    let logs = logged_debug(|| {
        moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))
    });
    assert_eq!(
        moved[0].1,
        MoveOutcome::Moved {
            from: Serial::new(3),
            to: Serial::new(9),
            steps: 1
        }
    );
    assert_eq!(serials(&live, "example-test"), Some(vec![]));
    assert_eq!(emptied(&logs, "example-test"), ["move"]);
    assert_eq!(emptied(&logs, "lab-test"), Vec::<String>::new());
    assert_eq!(list_at(&live.load().zones, "lab-test"), Some(lab));
    let at_n = zone_of(&live, "example-test");
    update_after(&manager, NOW + 200);
    assert_eq!(serials(&live, "example-test"), Some(vec![(9, 10)]));
    applies(&live, "example-test", &at_n);
}

/// A `SerialMove` whose middle step lands on W, a serial that the apex served. The zone serves
/// C = 3, and its row is put at W = C + 2^31 - 1, so the zone is behind it. The move to N = W + 1
/// is 2^31 away, past the limit of one step, so its plan writes C + (2^31 - 1) = W, then N. The
/// first serial F of the row is 5, the lowest that lets the update after the move inside 2^31 of
/// it: at F = 4 the serial N + 1 lies outside, and the witness refuses the update. No difference
/// starts or ends at W, so an IXFR from W or from C gets the whole zone. The control: the frames
/// hold the step at W, and the update after the move gives a difference from N. Breaks:
/// `write_move` that names no zone leaves no list, and a move named `Generation` gives the reason
/// `served-nothing`.
#[test]
fn a_serial_move_through_a_served_serial_gives_no_difference_from_it() {
    const W: u32 = 3 + ((1 << 31) - 1);
    const N: u32 = W + 1;
    let dir = example_at_3();
    example_row_at(&dir, 5, W);
    let (manager, live) = kept_start(&dir, NOW + 100);
    let mut moved = Vec::new();
    let logs = logged_debug(|| {
        moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))
    });
    assert_eq!(
        moved[0].1,
        MoveOutcome::Moved {
            from: Serial::new(3),
            to: Serial::new(N),
            steps: 2
        }
    );
    let frames = super::thaws::frames_of(&dir, "example-test");
    let serials_of: Vec<_> = frames.iter().map(|frame| (frame.1, frame.2)).collect();
    assert_eq!(serials_of[serials_of.len() - 2..], [(3, W), (W, N)]);
    assert_eq!(serials(&live, "example-test"), Some(vec![]));
    assert_eq!(emptied(&logs, "example-test"), ["move"]);
    update_after(&manager, NOW + 200);
    assert_eq!(serials(&live, "example-test"), Some(vec![(N, N + 1)]));
    assert!(since(&live, N));
    assert!(!since(&live, W));
    assert!(!since(&live, 3));
}

/// The lift of a wait that an owed result held, once a try settles the result and the row is at
/// the candidate, starts the list empty with the reason `served-nothing`, and the next update adds
/// one difference. The control: the same wait with its row ahead moves, with the reason `move`.
/// Break: `lift` that names no zone leaves no list, and the update then starts one empty.
#[test]
fn the_lift_after_a_settled_result_starts_the_list_empty() {
    for at_row in [true, false] {
        let dir = example_at_3();
        example_row_at(&dir, 3, 8);
        let (manager, live) = kept_start(&dir, NOW + 100);
        let id = super::waits::example();
        manager.owe_refused_change_for_tests(&id, "k-owed");
        crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
        let held = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
        assert!(matches!(held[0].1, MoveOutcome::Waits(_)), "{held:?}");
        if at_row {
            let mut witness = manager.witness_lock();
            let witness = witness.as_mut().unwrap();
            let candidate = witness.waits.get(&id).unwrap().candidate(&id).unwrap();
            let (serial, digest) = (candidate.soa().serial, candidate.digest().octets());
            let row = witness.rows.get_mut(&wire("example.test")).unwrap();
            (row.serial, row.digest) = (serial, Some(digest));
            let row = row.clone();
            witness.store.write_row_as_is(&row).unwrap();
        }
        {
            let held = manager.hold_applying().unwrap();
            held.locked().try_every_owed();
        }
        let mut moved = Vec::new();
        let logs = logged_debug(|| {
            moved = manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 170))
        });
        assert_eq!(serials(&live, "example-test"), Some(vec![]), "{moved:?}");
        let head = served(&live, "example-test").0;
        match at_row {
            true => {
                assert_eq!(moved[0].1, MoveOutcome::Lifted);
                assert_eq!(head, 3);
                assert_eq!(emptied(&logs, "example-test"), ["served-nothing"]);
            }
            false => {
                assert!(matches!(moved[0].1, MoveOutcome::Moved { .. }), "{moved:?}");
                assert_eq!(emptied(&logs, "example-test"), ["move"]);
            }
        }
        let before = zone_of(&live, "example-test");
        update_after(&manager, NOW + 200);
        assert_eq!(serials(&live, "example-test"), Some(vec![(head, head + 1)]));
        applies(&live, "example-test", &before);
    }
}
