//! The crashes and the interactions of a move.

// The tests of the seams build with debug assertions alone, and their helpers with them.

#[cfg(debug_assertions)]
use super::super::hooks::CRASH;
#[cfg(debug_assertions)]
use super::super::serial_move::MoveCrash;
#[cfg(debug_assertions)]
use super::waits::lab_transactions;
#[cfg(debug_assertions)]
use super::waits::{add_lab, edit_lab, waiting};
use super::*;
use crate::command::journal::updates::tests::{add, command};
#[cfg(debug_assertions)]
use dns_proto::Serial;
#[cfg(debug_assertions)]
use tadoru_core::UnixSeconds;

/// The serial that `lab.test` serves, the transactions of its journal and the states of the moves
/// in the ledger, after a start of `dir` at `now` and a run of the queue, with the wall clock
/// `clock` where one is given.
#[cfg(debug_assertions)]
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
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(now + 10));
    assert_eq!(stop_in(&live, "lab-test"), Some(None), "the zone serves");
    let serial = served(&live, "lab-test").0;
    let mut moves: Vec<_> = manager
        .control
        .audit(UnixSeconds::new(0), 50)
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
#[cfg(debug_assertions)]
fn after_a_start(
    dir: &tempfile::TempDir,
    now: i64,
) -> (u32, Vec<(u32, u32)>, Vec<tadoru_core::CommandState>) {
    after_a_start_at(dir, now, None)
}

/// Copy the tree `from` into `to`, files and directories.
#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
fn lab_journal(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("state")
        .join(crate::ZONES_DIR)
        .join("lab-test")
        .join(zone_store::journal::FILE)
}

/// The wall clock of the moves of three steps, K.
#[cfg(debug_assertions)]
const CLOCK: i64 = 2_000_000_000;

/// A start of `lab.test` that waits for a move of two steps: its row holds F = W = 1000, the zone
/// serves C = 2^31 + 1000, exactly 2^31 from W, and the move by `increment` goes to N = 1001
/// through 999.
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
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = Serial::new(row_at);
    held.serial = Serial::new(row_at);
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
#[cfg(debug_assertions)]
fn lab_row(dir: &tempfile::TempDir) -> (u32, u32) {
    row(&rows_of(dir), "lab.test")
        .map(|row| (row.first.value(), row.serial.value()))
        .unwrap()
}

/// A crash at each point of a move of two steps from C = 2^31 + 1000, and of three steps from
/// C = K + 1, and then a restart: each ends with the zone serving N, its row at N and its first
/// serial kept, so no reset of the witness is needed and no serial is spent past N.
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
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 150));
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
/// no reset of the witness and no serial past N. Each cut reads as its whole frames and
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
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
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

/// A stop of every zone at the start holds the move: the gate judges no zone,
/// so no wait, no row and no frame. The control: the same start with no such stop waits.
#[cfg(debug_assertions)]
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
                manager.locked_for_tests(|locked| {
                    locked.stop_every_zone_at_start("a test stops every zone")
                });
            }
        });
        replayed.unwrap();
        let id = zone::ZoneId::new("lab-test").unwrap();
        assert_eq!(manager.witness_wait_of(&id).is_none(), every);
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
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
/// with the server stopped, each bring the zone back to its files, behind its row. Neither read
/// what the damage hid, so the next two starts stop the zone with `freeze-uncertain`, and neither
/// moves it nor writes a frame or a row: no `SerialMove` and no cut lifts the doubt. A statement of
/// the freeze state brings the move back. The control is the start before the damage, which judges
/// `Same`.
#[cfg(debug_assertions)]
#[test]
fn a_cut_and_a_remake_before_the_start_each_stop_the_zone_freeze_uncertain() {
    for remake in [false, true] {
        let (dir, manager, _live) = waiting();
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        drop(manager);
        assert_eq!(after_a_start(&dir, NOW + 200).0, 2, "remake {remake}");
        let path = state_root(&dir)
            .join(crate::ZONES_DIR)
            .join("lab-test")
            .join(zone_store::journal::FILE);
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
            by: &tadoru_core::Acting::server(),
            summary: "zone journal command lab-test",
            now: UnixSeconds::new(NOW + 250),
        };
        match remake {
            false => {
                let crate::command::CutDecision::Cut(cut) =
                    manager.stopped().decide_cut(&lab, Some(0)).unwrap()
                else {
                    panic!("a cut");
                };
                manager.stopped().make_cut(cut, &journal_command).unwrap();
            }
            true => {
                let crate::command::RemakeDecision::Remake(made) =
                    manager.stopped().decide_remake(&lab).unwrap()
                else {
                    panic!("a remake");
                };
                manager
                    .stopped()
                    .make_remake(made, &journal_command)
                    .unwrap();
            }
        }
        drop(manager);
        let journal = lab_transactions(&dir);
        let rows = rows_of(&dir);
        for now in [NOW + 300, NOW + 400] {
            let (manager, live, _witness, replayed) = started(&dir, now, |_| {});
            replayed.unwrap();
            assert_eq!(
                manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(now + 10)),
                Vec::new()
            );
            let stop = stop_in(&live, "lab-test").unwrap().unwrap();
            let by = if remake { "a remake" } else { "a cut" };
            assert!(
                stop.starts_with(crate::command::witness::STOP_FREEZE_UNCERTAIN)
                    && stop.contains(&format!(
                        "of zone lab-test was made by {by} that did not read"
                    )),
                "{stop}"
            );
            drop(manager);
            assert_eq!(lab_transactions(&dir), journal, "remake {remake}");
            assert_eq!(rows_of(&dir), rows, "remake {remake}");
        }
    }
}

/// The move after a statement: a damaged tail, then a cut of the journal to its base or a remake,
/// with the server stopped, then `--not-frozen`. The next start moves the zone past its row once,
/// and a second start moves nothing. The control is the test above: with no statement, each start
/// stops the zone with `freeze-uncertain`.
#[cfg(debug_assertions)]
#[test]
fn a_cut_and_a_remake_each_followed_by_a_statement_lead_to_one_move() {
    for remake in [false, true] {
        let (dir, manager, _live) = waiting();
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        drop(manager);
        assert_eq!(after_a_start(&dir, NOW + 200).0, 2, "remake {remake}");
        let path = state_root(&dir)
            .join(crate::ZONES_DIR)
            .join("lab-test")
            .join(zone_store::journal::FILE);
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
            by: &tadoru_core::Acting::server(),
            summary: "zone journal command lab-test",
            now: UnixSeconds::new(NOW + 250),
        };
        match remake {
            false => {
                let crate::command::CutDecision::Cut(cut) =
                    manager.stopped().decide_cut(&lab, Some(0)).unwrap()
                else {
                    panic!("a cut");
                };
                manager.stopped().make_cut(cut, &journal_command).unwrap();
            }
            true => {
                let crate::command::RemakeDecision::Remake(made) =
                    manager.stopped().decide_remake(&lab).unwrap()
                else {
                    panic!("a remake");
                };
                manager
                    .stopped()
                    .make_remake(made, &journal_command)
                    .unwrap();
            }
        }
        let crate::command::StatementDecision::Statement(statement) = manager
            .stopped()
            .decide_statement(
                &lab,
                crate::command::Stated::NotFrozen,
                UnixSeconds::new(NOW + 260),
            )
            .unwrap()
        else {
            panic!("a statement");
        };
        manager
            .stopped()
            .make_statement(
                statement,
                &crate::command::tests::id("stated"),
                ("uid:1000", &tadoru_core::Acting::server()),
                UnixSeconds::new(NOW + 260),
            )
            .unwrap();
        drop(manager);
        assert_eq!(after_a_start(&dir, NOW + 300).0, 3, "remake {remake}");
        assert_eq!(after_a_start(&dir, NOW + 400).0, 3, "remake {remake}");
    }
}

/// A change of records that the zone owes holds its move: the try of the move finds the ledger
/// failing, the move waits with the reason that names the change, and writes nothing. The zone
/// stays stopped at each point, so no answer comes from its candidate before the move. Once a try
/// settles the result, the move wakes and lands, also where a generation came between, which gave
/// the wait its own candidate and revision, and left the head of the zone unsettled, which comes
/// back from the replay of that generation. The control: the same move with no owed result lands at
/// the first run.
#[test]
fn an_owed_result_holds_the_move_until_it_settles() {
    for (owes, between) in [(true, false), (true, true), (false, false)] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut ahead = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        ahead.serial = ahead.serial.plus(5);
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
            crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
            let held = manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 150));
            crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
            assert!(
                matches!(&held[0].1, MoveOutcome::Waits(reason) if reason.contains("change of records")),
                "{held:?}"
            );
            assert!(stopped(&live));
            assert_eq!(
                manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 160)),
                [],
                "the owed move is not queued"
            );
            assert!(stopped(&live));
            if between {
                // The try of the generation finds the ledger failing too, so the result stays
                // owed through it.
                crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
                add_zone(&manager, "other", 4, NOW + 155);
                crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
                assert!(stopped(&live), "the generation keeps the zone stopped");
            }
            {
                let held = manager.hold_applying().unwrap();
                held.locked().try_every_owed();
            }
            assert!(stopped(&live), "the wake moves nothing by itself");
        }
        // The wake queues the move, which judges the zone again. Where a generation came between,
        // the zone takes its head back from the replay of that generation, so the move lands in
        // this process too.
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 170));
        assert!(
            matches!(moved[0].1, MoveOutcome::Moved { steps: 1, .. }),
            "{moved:?}"
        );
        assert!(!stopped(&live));
        assert_eq!(served(&live, "example-test").0, ahead.serial.plus(1));
    }
}

/// A zone of `example.test` that waits for its move past a row 5 serials ahead, and owes the result
/// of a change of records that a try of this process settles. Gives the dir, the manager, where it
/// publishes, and the serial that the move serves.
fn owing_example() -> (tempfile::TempDir, ConfigManager, Arc<Live>, u32) {
    owing_example_cut(false)
}

/// [`owing_example`], where `cut` checkpoints the zone with the server stopped, so its journal
/// holds no frame past its files.
fn owing_example_cut(cut: bool) -> (tempfile::TempDir, ConfigManager, Arc<Live>, u32) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    if cut {
        // A checkpoint by hand with the server stopped: the files then hold every transaction of
        // the journal, which holds no frame past them. A cut to the base left the same journal
        // until a cut that did not read what it dropped was read as a doubt of the freeze state of
        // the zone, so the start would stop the zone.
        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_live(Arc::new(Live::starting()));
        manager.recover(UnixSeconds::new(NOW + 50)).unwrap();
        manager
            .stopped()
            .checkpoint_with_server_stopped(
                &super::waits::example(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(NOW + 50),
            )
            .unwrap();
    }
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut ahead = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    ahead.serial = ahead.serial.plus(5);
    store
        .record(&[state::WitnessWrite::Import(ahead.clone())])
        .unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    manager.owe_refused_change_for_tests(&super::waits::example(), "k-owed");
    (dir, manager, live, ahead.serial.plus(1).value())
}

/// The wake of a move that waited for an owed result publishes the reason of the move again, which
/// the checks of the move read as its own stop. The control: before the wake, the published stop
/// names the result that the move waits for.
#[test]
fn the_wake_of_an_owed_move_publishes_its_reason() {
    let (_dir, manager, live, _) = owing_example();
    let id = super::waits::example();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    let before = stop_in(&live, "example-test").flatten().unwrap();
    assert!(before.contains("change of records"), "{before}");
    {
        let held = manager.hold_applying().unwrap();
        held.locked().try_every_owed();
    }
    let after = stop_in(&live, "example-test").flatten().unwrap();
    assert!(!after.contains("change of records"), "{after}");
    assert_eq!(
        manager.witness_wait_of(&id).as_deref(),
        Some(after.as_str())
    );
}

/// A generation that runs while a zone waits `Move` and owes a result, before any move tries that
/// result, leaves the head of the zone unsettled. The first move then settles the result in its own
/// try, and takes the head back from the replay of that generation, so it lands.
#[test]
fn a_generation_before_the_first_move_keeps_the_evidence_of_its_replay() {
    let (_dir, manager, live, moved_to) = owing_example();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    add_zone(&manager, "other", 4, NOW + 155);
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    assert!(stop_in(&live, "example-test").unwrap().is_some());
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 170));
    assert!(
        matches!(moved[0].1, MoveOutcome::Moved { steps: 1, .. }),
        "{moved:?}"
    );
    assert_eq!(served(&live, "example-test").0, moved_to);
}

/// The head comes back only where the replay of the generation agrees with the result: a replay
/// whose history differs, as a journal written beside this process would give, leaves the head
/// unsettled, and the move stops the zone until a start.
#[test]
fn a_head_comes_back_only_where_the_history_agrees() {
    let (_dir, manager, live, _) = owing_example();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    add_zone(&manager, "other", 4, NOW + 155);
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    {
        let mut held = manager.witness_lock();
        let wait = held
            .as_mut()
            .unwrap()
            .waits
            .get_mut(&super::waits::example())
            .unwrap();
        if let Some(crate::command::journal::updates::Head::At { history, .. }) =
            wait.replayed.as_mut()
        {
            *history = [0xee; 32];
        } else {
            panic!(
                "the generation kept the evidence of its replay: {:?}",
                wait.replayed
            );
        }
    }
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 170));
    assert!(
        matches!(&moved[0].1, MoveOutcome::Stopped(reason) if reason.contains("did not settle")),
        "{moved:?}"
    );
    assert!(stop_in(&live, "example-test").unwrap().is_some());
}

/// A generation that finds the journal of a zone damaged while the move of that zone waits for an
/// owed result stops the zone for its journal, and publishes that reason, not the reason of the
/// wait. The settle of the result later keeps it: the zone stays stopped for its journal, and its
/// wait goes. The control: before the damage, the zone publishes its wait.
#[test]
fn a_stop_for_the_journal_outlives_the_owed_wake() {
    let (dir, manager, live, _) = owing_example();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    let waiting = stop_in(&live, "example-test").flatten().unwrap();
    assert!(waiting.contains("change of records"), "{waiting}");
    let path = state_root(&dir)
        .join(crate::ZONES_DIR)
        .join("example-test")
        .join(zone_store::journal::FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, bytes).unwrap();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    add_zone(&manager, "other", 4, NOW + 155);
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    let read = stop_in(&live, "example-test").flatten().unwrap();
    assert!(!read.starts_with("witness"), "{read}");
    {
        let held = manager.hold_applying().unwrap();
        held.locked().try_every_owed();
    }
    assert_eq!(stop_in(&live, "example-test").flatten(), Some(read));
    assert!(manager.witness_wait_of(&super::waits::example()).is_none());
}

/// After the wake of an owed move, the replays of the move read its published stop as its own: they
/// replay another zone that this process holds stopped, and the move lands. The control: before the
/// wake the stop and the wait agree too. The repair of a missing journal reads the stop the same
/// way, in `a_woken_move_makes_its_missing_journal_again`.
#[test]
fn the_replays_of_a_woken_move_read_its_stop_as_their_own() {
    let (_dir, manager, live, moved_to) = owing_example();
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    // The generation tries the owed result too, so the ledger fails for it, and the result stays
    // owed until the try below.
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
    add_zone(&manager, "lab", 1, NOW + 152);
    crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
    let lab = super::waits::lab();
    manager
        .zones()
        .freeze(
            &lab,
            crate::command::tests::id("freeze"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 153),
        )
        .unwrap();
    manager.locked_for_tests(|locked| locked.stop_zone(&lab, "a test holds the zone"));
    let example = super::waits::example();
    let held = |manager: &ConfigManager| {
        let applying = manager.hold_applying().unwrap();
        manager
            .held_replays(
                &applying,
                crate::command::journal::updates::Writing::SerialMove,
                &example,
            )
            .unwrap()
            .counts_for_tests()
    };
    assert_eq!(
        held(&manager),
        (1, 0),
        "before the wake, the stop and the wait agree"
    );
    {
        let held = manager.hold_applying().unwrap();
        held.locked().try_every_owed();
    }
    assert_eq!(held(&manager), (1, 0), "the published stop is the wait's");
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 170));
    assert!(matches!(moved[0].1, MoveOutcome::Moved { .. }), "{moved:?}");
    assert_eq!(served(&live, "example-test").0, moved_to);
}

/// The frames of the journal of `example-test` under the state root of `dir`.
fn frames_of_example(dir: &tempfile::TempDir) -> Vec<(zone::journal::Kind, u32, u32)> {
    super::thaws::frames_of(dir, "example-test")
}

/// The journal of `example-test` under the state root of `dir`.
fn example_journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    state_root(dir)
        .join(crate::ZONES_DIR)
        .join("example-test")
        .join(zone_store::journal::FILE)
}

/// After the wake of an owed move, the repair of a missing journal reads the published stop of the
/// move as its own, and makes the journal again, and the move lands in it: the remake moves the
/// head that the wake gave back to the new journal. The zone is one whose journal a cut left with
/// no frame, so a missing journal of it is not lost: a zone whose journal holds a frame past its
/// files reads as lost, and nothing is made again. The control: a zone that a test stops for
/// another reason gets no journal made again, and does not move.
#[test]
fn a_woken_move_makes_its_missing_journal_again() {
    for other in [false, true] {
        let (dir, manager, live, moved_to) = owing_example_cut(true);
        crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(2));
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        crate::command::journal::record_submit::LEDGER_FAILS.with(|fails| fails.set(0));
        {
            let held = manager.hold_applying().unwrap();
            held.locked().try_every_owed();
        }
        if other {
            manager.locked_for_tests(|locked| {
                locked.stop_zone(&super::waits::example(), "a test stops the zone")
            });
        }
        let path = example_journal(&dir);
        std::fs::remove_file(&path).unwrap();
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 170));
        assert_eq!(path.exists(), !other, "other stop {other}: {moved:?}");
        match other {
            false => {
                assert!(
                    matches!(moved.as_slice(), [(_, MoveOutcome::Moved { .. })]),
                    "{moved:?}"
                );
                assert_eq!(served(&live, "example-test").0, moved_to);
                assert!(!frames_of_example(&dir).is_empty());
                // This process read the zone with no doubt at its start, so the journal that the
                // move makes again records `held`.
                let made = manager
                    .control
                    .journals_of("example-test", &[])
                    .unwrap()
                    .last()
                    .map(|journal| journal.row.freeze_read);
                assert_eq!(made, Some(Some(state::FreezeRead::Held)));
            }
            true => assert!(
                !matches!(moved.as_slice(), [(_, MoveOutcome::Moved { .. })]),
                "{moved:?}"
            ),
        }
    }
}
