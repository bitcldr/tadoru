//! The crashes and the interactions of a move (task 8e of `01-serial-witness.md`, ADR-198).

// The tests of the seams build with debug assertions alone, and their helpers with them.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::super::serial_move::{CRASH, MoveCrash};
use super::waits::{add_lab, edit_lab, lab_transactions, waiting};
use super::*;
use crate::command::updates::tests::{add, command};

/// The serial that `lab.test` serves, the transactions of its journal and the states of the moves
/// in the ledger, after a start of `dir` at `now` and a run of the queue, with the wall clock
/// `clock` where one is given.
fn after_a_start_at(
    dir: &tempfile::TempDir,
    now: i64,
    clock: Option<fn() -> i64>,
) -> (u32, Vec<(u32, u32)>, Vec<tadoru_core::CommandState>) {
    let (manager, live, _witness, replayed) = started(dir, now, |manager| {
        if let Some(clock) = clock {
            manager.set_wall_clock_for_tests(clock);
        }
    });
    replayed.unwrap();
    manager.run_serial_moves(now + 10);
    assert_eq!(stop_in(&live, "lab-test"), Some(None), "the zone serves");
    let serial = served(&live, "lab-test").0;
    let mut moves: Vec<_> = manager
        .control
        .audit(0, 50)
        .unwrap()
        .into_iter()
        .filter(|row| matches!(row.origin, tadoru_core::ChangeOrigin::Witness { .. }))
        .map(|row| (row.received_at, row.state))
        .collect();
    moves.sort_by_key(|(at, _)| *at);
    drop(manager);
    (
        serial,
        lab_transactions(dir),
        moves.into_iter().map(|(_, state)| state).collect(),
    )
}

/// [`after_a_start_at`] with the clock of the system.
fn after_a_start(
    dir: &tempfile::TempDir,
    now: i64,
) -> (u32, Vec<(u32, u32)>, Vec<tadoru_core::CommandState>) {
    after_a_start_at(dir, now, None)
}

/// Copy the tree `from` into `to`, files and directories.
fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// The journal of `lab-test` in `dir`.
fn lab_journal(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("state")
        .join(crate::zones::DIR)
        .join("lab-test")
        .join(crate::journal::FILE)
}

/// The wall clock of the moves of three steps, K.
const CLOCK: i64 = 2_000_000_000;

/// A start of `lab.test` that waits for a move of two steps (R-W8A-001): its row holds
/// F = W = 1000, the zone serves C = 2^31 + 1000, exactly 2^31 from W, and the move by
/// `increment` goes to N = 1001 through 999.
#[cfg(debug_assertions)]
fn two_steps() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    waiting_at(2_147_484_648, "increment", 1000, None)
}

/// A start of `lab.test` that waits for a move of three steps: its row holds F = W = K - (2^31 - 1)
/// for the clock K of `unixtime`, the zone serves C = K + 1, exactly 2^31 from W, and the move
/// goes to N = K through K + 2^31 and K - 1.
#[cfg(debug_assertions)]
fn three_steps() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    waiting_at(2_000_000_001, "unixtime", 4_147_483_649, Some(|| CLOCK))
}

/// A start of `lab.test`, by `scheme`, at `serial`, with its row put at F = W = `row` by hand,
/// and a second start that makes it wait.
#[cfg(debug_assertions)]
fn waiting_at(
    serial: u32,
    scheme: &str,
    row_at: u32,
    clock: Option<fn() -> i64>,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    add_lab(&manager, serial, scheme, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let (store, _) = SerialWitness::open(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = row_at;
    held.serial = row_at;
    store.write_row_as_is(&held).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        if let Some(clock) = clock {
            manager.set_wall_clock_for_tests(clock);
        }
    });
    replayed.unwrap();
    assert!(manager.witness_wait_of(&super::waits::lab()).is_some());
    (dir, manager, live)
}

/// A setup of a waiting `lab.test`.
#[cfg(debug_assertions)]
type Setup = fn() -> (tempfile::TempDir, ConfigManager, Arc<Live>);

/// The first serial and the serial of the row of `lab.test` in `dir`.
fn lab_row(dir: &tempfile::TempDir) -> (u32, u32) {
    row(&rows_of(dir), "lab.test")
        .map(|row| (row.first, row.serial))
        .unwrap()
}

/// A crash at each point of a move of two steps from C = 2^31 + 1000, and of three steps from
/// C = K + 1, and then a restart: each ends with the zone serving N, its row at N and its first
/// serial kept, so no reset of the witness is needed and no serial is spent past N (ADR-198).
/// Before the append the restart moves the zone again. After the append and before the row, it
/// finds the zone ahead of the row before the move and writes the row. After the row, it judges
/// `Same`. The serials are written by hand. The control is the move of each case with no crash,
/// which serves N.
#[cfg(debug_assertions)]
#[test]
fn a_crash_at_each_point_of_a_move_ends_in_a_zone_that_serves() {
    let crashes = [
        None,
        Some(MoveCrash::Ledger),
        Some(MoveCrash::Append),
        Some(MoveCrash::Row),
        Some(MoveCrash::Publish),
    ];
    for (case, setup, first, target, clock) in [
        ("two steps", two_steps as Setup, 1000, 1001, None),
        (
            "three steps",
            three_steps as Setup,
            4_147_483_649,
            2_000_000_000,
            Some((|| CLOCK) as fn() -> i64),
        ),
    ] {
        for crash in crashes {
            let (dir, manager, _live) = setup();
            CRASH.with(|cell| cell.set(crash));
            manager.run_serial_moves(NOW + 150);
            CRASH.with(|cell| cell.set(None));
            drop(manager);
            let (serial, _, _) = after_a_start_at(&dir, NOW + 200, clock);
            assert_eq!(serial, target, "{case} {crash:?}");
            assert_eq!(lab_row(&dir), (first, target), "{case} {crash:?}");
        }
    }
}

/// A move whose one write a crash cuts at each octet of its group, and then a restart, for two
/// steps and for three: each restart reaches a zone that serves with its first serial kept, with
/// no reset of the witness and no serial past N (ADR-198). Each cut reads as its whole frames and
/// a short tail after them, never as damage, so the start meets one of a few states: for each
/// count of whole frames, with a short tail or none. Each such state restarts for real. Two steps:
/// a cut before the whole first frame serves C to the judgment, and one whole frame serves 999,
/// behind the row at 1000. Both move to 1001, and the whole group serves 1001. Three steps: a cut
/// before the whole first frame moves C to K again, one whole frame serves K + 2^31 = F - 1,
/// behind the row, which moves to K, two whole frames serve K - 1, ahead of the row, which serves
/// as it is, and the whole group serves K. The serials are written by hand.
#[cfg(debug_assertions)]
#[test]
fn a_cut_at_each_octet_of_a_group_ends_in_a_zone_that_serves() {
    for (case, setup, first, clock) in [
        ("two steps", two_steps as Setup, 1000, None),
        (
            "three steps",
            three_steps as Setup,
            4_147_483_649,
            Some((|| CLOCK) as fn() -> i64),
        ),
    ] {
        let (dir, manager, _live) = setup();
        CRASH.with(|cell| cell.set(Some(MoveCrash::Append)));
        manager.run_serial_moves(NOW + 150);
        drop(manager);
        let bytes = std::fs::read(lab_journal(dir.path())).unwrap();
        let outline = zone::journal::outline(&bytes).unwrap();
        let lengths: Vec<usize> = outline
            .frames
            .iter()
            .map(|frame| usize::try_from(frame.length).unwrap())
            .collect();
        let end = bytes.len();
        let group = end - lengths.iter().sum::<usize>();
        let before = outline.frames.len() - lengths.len();
        let mut edges = vec![group];
        for length in &lengths {
            edges.push(edges.last().unwrap() + length);
        }
        let mut states: Vec<(usize, bool, usize)> = Vec::new();
        for cut in group..=end {
            let whole = edges.iter().filter(|edge| **edge <= cut).count() - 1;
            let short = !edges.contains(&cut);
            let read = zone::journal::outline(&bytes[..cut]).unwrap();
            assert_eq!(read.frames.len(), before + whole, "{case} cut at {cut}");
            assert_eq!(
                matches!(read.end, zone::journal::End::Short { .. }),
                short,
                "{case} cut at {cut}"
            );
            if !states.iter().any(|(w, s, _)| (*w, *s) == (whole, short)) {
                states.push((whole, short, cut));
            }
        }
        assert_eq!(states.len(), 2 * lengths.len() + 1, "{case}: {states:?}");
        for (whole, short, cut) in states {
            let copy = tempfile::tempdir().unwrap();
            copy_tree(dir.path(), copy.path());
            std::fs::write(lab_journal(copy.path()), &bytes[..cut]).unwrap();
            let (serial, _, _) = after_a_start_at(&copy, NOW + 200, clock);
            let target = match (case, whole) {
                ("two steps", _) => 1001,
                (_, 2) => 1_999_999_999,
                _ => 2_000_000_000,
            };
            assert_eq!(
                serial, target,
                "{case} cut at {cut}, {whole} whole, short {short}"
            );
            assert_eq!(lab_row(&copy), (first, target), "{case} cut at {cut}");
        }
    }
}

/// A stop of every zone at the start (ADR-170 point 6) holds the move: the gate judges no zone,
/// so no wait, no row and no frame. The control: the same start with no such stop waits.
#[test]
fn a_stop_of_every_zone_holds_the_move() {
    for every in [true, false] {
        let (dir, manager, _live) = serving();
        add_lab(&manager, 1, "increment", 110);
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let before = rows_of(&dir);
        offline(&dir, NOW + 100, |manager| {
            edit_lab(manager, 1, 9, NOW + 100)
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
            if every {
                manager.stop_every_zone_at_start("a test stops every zone");
            }
        });
        replayed.unwrap();
        let id = zone::ZoneId::new("lab-test").unwrap();
        assert_eq!(manager.witness_wait_of(&id).is_none(), every);
        let moved = manager.run_serial_moves(NOW + 150);
        assert_eq!(moved.is_empty(), every);
        assert!(stop_in(&live, "lab-test").unwrap().is_some() || !every);
        drop(manager);
        if every {
            assert_eq!(lab_transactions(&dir), []);
            assert_eq!(rows_of(&dir), before);
        }
    }
}

/// A damaged tail stops the zone for its journal. A cut of the journal to its base, and a remake,
/// with the server stopped, each bring the zone back to its files, behind its row, and the next
/// start moves it once: past the row at 2, to 3. A start after that moves nothing. The control is
/// the start before the damage, which judges `Same`.
#[test]
fn a_cut_and_a_remake_before_the_start_each_lead_to_one_move() {
    for remake in [false, true] {
        let (dir, manager, _live) = waiting();
        manager.run_serial_moves(NOW + 150);
        drop(manager);
        assert_eq!(after_a_start(&dir, NOW + 200).0, 2, "remake {remake}");
        let path = state_root(&dir)
            .join(crate::zones::DIR)
            .join("lab-test")
            .join(crate::journal::FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(&path, &bytes).unwrap();
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let lab = zone::ZoneId::new("lab-test").unwrap();
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = crate::command::tests::id("journal-command");
        let journal_command = state::JournalCommand {
            id: &id,
            origin: &origin,
            summary: "zone journal command lab-test",
            now: NOW + 250,
        };
        match remake {
            false => {
                let crate::command::CutDecision::Cut(cut) =
                    manager.decide_cut(&lab, Some(0)).unwrap()
                else {
                    panic!("a cut");
                };
                manager.make_cut(cut, &journal_command).unwrap();
            }
            true => {
                let crate::command::RemakeDecision::Remake(made) =
                    manager.decide_remake(&lab).unwrap()
                else {
                    panic!("a remake");
                };
                manager.make_remake(made, &journal_command).unwrap();
            }
        }
        drop(manager);
        let (serial, journal, _) = after_a_start(&dir, NOW + 300);
        assert_eq!((serial, journal), (3, vec![(1, 3)]), "remake {remake}");
        let (serial, journal, _) = after_a_start(&dir, NOW + 400);
        assert_eq!((serial, journal), (3, vec![(1, 3)]), "remake {remake}");
    }
}

/// A change of records that the zone owes holds its move: the try of the move finds the ledger
/// failing, the move waits with the reason that names the change, and writes nothing. The zone
/// stays stopped at each point, so no answer comes from its candidate before the move. Once a try
/// settles the result, the move wakes and lands, also where a generation came between, which
/// gave the wait its own candidate and revision (R-W8-003). The control: the same move with no
/// owed result lands at the first run.
#[test]
fn an_owed_result_holds_the_move_until_it_settles() {
    for (owes, between) in [(true, false), (true, true), (false, false)] {
        let (dir, manager, _live) = serving();
        manager
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let (store, _) = SerialWitness::open(&state_root(&dir)).unwrap();
        let mut ahead = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        ahead.serial += 5;
        store
            .record(&[state::WitnessWrite::Import(ahead.clone())])
            .unwrap();
        drop(store);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let stopped = |live: &Live| stop_in(live, "example-test").unwrap().is_some();
        assert!(stopped(&live));
        if owes {
            manager.owe_refused_change_for_tests(&id, "k-owed");
            crate::command::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
            let held = manager.run_serial_moves(NOW + 150);
            crate::command::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
            assert!(
                matches!(&held[0].1, MoveOutcome::Waits(reason) if reason.contains("change of records")),
                "{held:?}"
            );
            assert!(stopped(&live));
            assert_eq!(
                manager.run_serial_moves(NOW + 160),
                [],
                "the owed move is not queued"
            );
            assert!(stopped(&live));
            if between {
                // The try of the generation finds the ledger failing too, so the result stays
                // owed through it.
                crate::command::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
                add_zone(&manager, "other", 4, NOW + 155);
                crate::command::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
                assert!(stopped(&live), "the generation keeps the zone stopped");
            }
            {
                let _held = manager.hold_applying().unwrap();
                manager.try_every_owed();
            }
            assert!(stopped(&live), "the wake moves nothing by itself");
        }
        let moved = manager.run_serial_moves(NOW + 170);
        if between {
            // The wake queues the move, which judges the zone again (R-W8-003). The generation
            // left the head of the zone that owed a result unsettled, as it leaves it for every
            // writer of its journal (ADR-095 Decision 6), so the move stops the zone until a start.
            assert!(
                matches!(&moved[0].1, MoveOutcome::Stopped(reason) if reason.contains("did not settle")),
                "{moved:?}"
            );
            assert!(stopped(&live));
            continue;
        }
        assert!(
            matches!(moved[0].1, MoveOutcome::Moved { steps: 1, .. }),
            "{moved:?}"
        );
        assert!(!stopped(&live));
        assert_eq!(served(&live, "example-test").0, ahead.serial + 1);
    }
}
