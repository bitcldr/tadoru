//! The write of a `SerialMove`.

// The tests of the seams build with debug assertions alone, and their helpers with them.

#[cfg(debug_assertions)]
use super::waits::add_lab;
#[cfg(debug_assertions)]
use super::waits::lab_transactions;
use super::waits::{edit_lab, example_waiting, lab, waiting};
use super::*;
#[cfg(debug_assertions)]
use dns_proto::Serial;
#[cfg(debug_assertions)]
use tadoru_core::UnixSeconds;

/// The wall clock of the moves of a test of three steps.
#[cfg(debug_assertions)]
const CLOCK: i64 = 2_000_000_000;

/// A static zone behind its row gets its first journal from the move: one transaction from its
/// serial to the next of its row, and the zone serves it. The ledger holds a command of origin
/// `witness`, applied, which the audit shows. A second run of the queue moves nothing. The
/// control: before the run, the zone has no journal.
#[cfg(debug_assertions)]
#[test]
fn a_static_zone_gets_its_first_journal_from_its_move() {
    let (dir, manager, live) = waiting();
    assert_eq!(lab_transactions(&dir), []);
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(
        moved,
        [(
            zone::ZoneId::new("lab-test").unwrap(),
            MoveOutcome::Moved {
                from: Serial::new(1),
                to: Serial::new(2),
                steps: 1
            }
        )]
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 2);
    assert_eq!(lab_transactions(&dir), [(1, 2)]);
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 160)),
        []
    );
    let audit = manager.control.audit(UnixSeconds::new(0), 20).unwrap();
    let rows: Vec<_> = audit
        .iter()
        .filter(|row| matches!(row.origin, tadoru_core::ChangeOrigin::Witness { .. }))
        .map(|row| (row.state, row.revision))
        .collect();
    assert_eq!(rows, [(tadoru_core::CommandState::Activated, None)]);
    drop(manager);
    let rows = rows_of(&dir);
    let lab = row(&rows, "lab.test").unwrap();
    assert_eq!((lab.first, lab.serial), (Serial::new(1), Serial::new(2)));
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
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = Serial::new(4_147_483_649);
    held.serial = Serial::new(4_147_483_649);
    store.write_row_as_is(&held).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        manager.set_wall_clock_for_tests(|| CLOCK);
    });
    replayed.unwrap();
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(
        moved[0].1,
        MoveOutcome::Moved {
            from: Serial::new(2_000_000_001),
            to: Serial::new(2_000_000_000),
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
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 250)),
        []
    );
    drop(manager);
    assert_eq!(rows_of(&dir), before);
    assert_eq!(lab_transactions(&dir).len(), 3);
}

/// A move of three steps writes the times of the SOA that it moves and of nothing else, also for a
/// zone that the store holds no point of: the times come from the candidate, not from the stopped
/// stand-in that the zone serves while it waits. The next start keeps them. Break: take the zone
/// that `live` serves as the zone before the move.
#[cfg(debug_assertions)]
#[test]
fn a_move_of_three_steps_times_its_soa_alone() {
    let (dir, manager, _live) = serving();
    add_lab(&manager, 2_000_000_001, "unixtime", 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = Serial::new(4_147_483_649);
    held.serial = Serial::new(4_147_483_649);
    store.write_row_as_is(&held).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        manager.set_wall_clock_for_tests(|| CLOCK);
    });
    replayed.unwrap();
    manager.zones().start_record_times_as_a_start();
    let lab = zone::ZoneId::new("lab-test").unwrap();
    assert!(matches!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))[0]
            .1,
        MoveOutcome::Moved { steps: 3, .. }
    ));
    let times =
        manager.locked_for_tests(|locked| locked.times_known(&lab).flatten().expect("known"));
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &lab)
        .unwrap();
    let soa = zone
        .holds()
        .find(|record| record.record_type() == dns_proto::RecordType::SOA)
        .unwrap();
    let digest = zone::RecordIdentity::of(soa).octets();
    assert_eq!(
        times.rows.keys().copied().collect::<Vec<_>>(),
        [digest],
        "the SOA alone"
    );
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 200, |manager| {
        manager.set_wall_clock_for_tests(|| CLOCK);
    });
    replayed.unwrap();
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked
            .times_known(&lab)
            .flatten()
            .expect("kept")
            .rows
            .len()),
        1
    );
}

/// A generation that lifts the wait of a zone takes its zone before from the stopped stand-in that
/// served during the wait, which holds none of its records: no record of it takes the time of that
/// generation, and the zone is unrepaired. Break: diff the stand-in, and every record takes the
/// time of the generation.
#[test]
fn a_generation_that_lifts_a_wait_times_no_record() {
    let (_dir, manager, live) = waiting();
    manager.zones().start_record_times_as_a_start();
    edit_lab(&manager, 5, 9, NOW + 200);
    assert_eq!(
        stop_in(&live, "lab-test"),
        Some(None),
        "control: the wait is lifted"
    );
    let lab = zone::ZoneId::new("lab-test").unwrap();
    let rows = manager.locked_for_tests(|locked| locked.times_known(&lab).flatten());
    assert!(
        rows.as_ref().is_none_or(|rows| rows.rows.is_empty()),
        "{rows:?}"
    );
}

/// The time of each record of a zone, by its identity.
type Times = Vec<([u8; 32], i64)>;

/// What the process knows of the times of `lab.test`.
fn lab_times(manager: &ConfigManager) -> Option<Option<Times>> {
    let known = manager.locked_for_tests(|locked| locked.times_known(&lab()));
    known.map(|known| {
        known.map(|known| {
            known
                .rows
                .iter()
                .map(|(digest, timed)| (*digest, timed.at().value()))
                .collect()
        })
    })
}

/// The identity of the record of type `kind` of `lab.test` as `live` serves it.
fn lab_record(live: &Live, kind: dns_proto::RecordType) -> [u8; 32] {
    let snapshot = live.load();
    let zone = snapshot.zones.iter().find(|zone| zone.id() == &lab());
    let record = zone
        .unwrap()
        .holds()
        .find(|record| record.record_type() == kind)
        .unwrap();
    zone::RecordIdentity::of(record).octets()
}

/// A zone that is stopped at the start, and that a generation of a setting meets so, shows no time
/// and takes none for the rest of the process, also once a later generation lifts the stop. After
/// one more start, a change has its time. Break: let the drain write a zone that is unrepaired.
#[test]
fn a_zone_that_a_generation_met_stopped_takes_times_after_one_more_start() {
    let (dir, manager, live) = waiting();
    manager.zones().start_record_times_as_a_start();
    assert_eq!(lab_times(&manager), Some(Some(vec![])), "control");
    generation(
        &manager,
        "note",
        crate::command::journal::updates::tests::note(),
        NOW + 190,
    );
    assert!(stop_in(&live, "lab-test").unwrap().is_some(), "control");
    assert_eq!(lab_times(&manager), Some(None));
    edit_lab(&manager, 5, 9, NOW + 200);
    assert_eq!(stop_in(&live, "lab-test"), Some(None), "control: it serves");
    assert_eq!(lab_times(&manager), Some(None), "it serves again");
    edit_lab(&manager, 6, 10, NOW + 210);
    assert_eq!(lab_times(&manager), Some(None), "a change after it");
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 300, |_| {});
    replayed.unwrap();
    manager.zones().start_record_times_as_a_start();
    assert_eq!(lab_times(&manager), Some(Some(vec![])));
    edit_lab(&manager, 7, 11, NOW + 310);
    let address = lab_record(&live, dns_proto::RecordType::A);
    let times = lab_times(&manager).flatten().expect("known");
    assert!(times.contains(&(address, NOW + 310)), "{times:?}");
    assert!(times.iter().all(|(_, at)| *at == NOW + 310), "{times:?}");
}

/// The start deletes the old rows of a stopped zone before the first move of its serial, so the
/// move right after it gives the SOA its time, no old row stays in the store, and the next start
/// keeps that time. Break: delete the rows after the moves.
#[test]
fn a_move_right_after_the_start_has_its_time_over_no_old_row() {
    let (dir, manager, _live) = waiting();
    let old = [7; 32];
    let stored = || {
        state::state_file::open_at_start(&state_root(&dir), &mut |_| {})
            .unwrap()
            .record_times()
            .unwrap()
    };
    let point = state::record_times::TimesPoint {
        version: [1; 16],
        revision: tadoru_core::Revision::new(1),
        record: [0; 32],
        files: [0; 32],
        head: state::record_times::TimesHead::Files,
    };
    let row =
        state::record_times::Timed::new(300, state::record_times::Switch::On, UnixSeconds::new(50));
    stored()
        .store
        .write(
            "lab-test",
            state::record_times::TimesWrite::Whole {
                rows: &[(old, row.unwrap())],
            },
            &point,
        )
        .unwrap();
    manager.zones().start_record_times_as_a_start();
    assert!(
        !stored().zones.contains_key("lab-test"),
        "deleted by the start"
    );
    // The frame of a move takes the wall clock.
    let clock = || {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        i64::try_from(since.unwrap().as_secs()).unwrap()
    };
    let from = clock();
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    let to = clock();
    assert!(matches!(moved[0].1, MoveOutcome::Moved { .. }), "{moved:?}");
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
    replayed.unwrap();
    manager.zones().start_record_times_as_a_start();
    let soa = lab_record(&live, dns_proto::RecordType::SOA);
    let times = lab_times(&manager).flatten().expect("known");
    assert!(
        matches!(times[..], [(digest, at)] if digest == soa && (from..=to).contains(&at)),
        "the SOA alone: {times:?}"
    );
}

/// The address of `ns.lab.test` as `live` serves it.
#[cfg(debug_assertions)]
fn lab_host(live: &Live) -> Option<String> {
    let name = dns_proto::Name::from_text("ns.lab.test").unwrap();
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "lab-test")
        .and_then(|zone| {
            zone.holds()
                .find(|record| {
                    record.name == name && record.record_type() == dns_proto::RecordType::A
                })
                .map(|record| format!("{:?}", record.rdata))
        })
}

/// A failed write of the row of the witness after the append, through the seam, stops the zone
/// until the process ends: the journal holds the move, the row does not, and nothing serves the
/// serial of the move. The next start judges the zone at the serial of the move against
/// the row before it, writes the row, and serves, with no serial more. The control: the queue does
/// not try the zone again in the process.
#[cfg(debug_assertions)]
#[test]
fn a_failed_write_of_the_row_after_the_append_stops_the_zone_until_a_start() {
    let (dir, manager, live) = waiting();
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_write();
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert!(
        matches!(&moved[0].1, MoveOutcome::Stopped(reason) if reason.contains("after the append")),
        "{moved:?}"
    );
    assert_eq!(lab_transactions(&dir), [(1, 2)]);
    assert!(stop_in(&live, "lab-test").unwrap().is_some());
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 160)),
        [],
        "no loop"
    );
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| row.serial),
        Some(Serial::new(1))
    );

    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
    replayed.unwrap();
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 250)),
        []
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 2);
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| row.serial),
        Some(Serial::new(2))
    );
    assert_eq!(lab_transactions(&dir), [(1, 2)]);
}

/// `lab.test` at serial 0, behind its row at F = W = 2^31 - 1, moves in two steps to 2^31: the last
/// step changes one ten-digit serial for another, but the move as a whole changes `0` into a
/// ten-digit serial. The room counts that change of nine octets.
#[cfg(debug_assertions)]
fn wide_move() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    add_lab(&manager, 0, "increment", 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = Serial::new(2_147_483_647);
    held.serial = Serial::new(2_147_483_647);
    store.write_row_as_is(&held).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    (dir, manager, live)
}

/// The bound of the text of `lab.test` as its wait holds it.
#[cfg(debug_assertions)]
fn lab_bound(manager: &ConfigManager) -> u64 {
    let held = manager.witness_lock();
    let wait = held.as_ref().unwrap().waits.get(&lab()).unwrap();
    wait.candidate(&lab()).unwrap().text_bound()
}

/// A room of one octet past the zone refuses the move, which needs nine more, and the zone stays
/// stopped with the reason of the room. The control: a room of a whole configuration moves it in
/// two steps, and the zone serves 2^31.
#[cfg(debug_assertions)]
#[test]
fn a_move_whose_serial_grows_is_held_to_the_room_of_its_change() {
    for tight in [true, false] {
        let (dir, manager, live) = wide_move();
        let bound = lab_bound(&manager);
        let file = if tight { bound + 1 } else { u64::MAX / 4 };
        manager.set_room_for_tests(file, u64::MAX / 4);
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        match tight {
            true => {
                assert!(
                    matches!(&moved[0].1, MoveOutcome::Refused(reason) if reason.contains("octets")),
                    "{moved:?}"
                );
                assert!(stop_in(&live, "lab-test").unwrap().is_some());
                assert_eq!(lab_transactions(&dir), []);
            }
            false => {
                assert_eq!(
                    moved[0].1,
                    MoveOutcome::Moved {
                        from: Serial::new(0),
                        to: Serial::new(2_147_483_648),
                        steps: 2
                    }
                );
                assert_eq!(served(&live, "lab-test").0, 2_147_483_648);
            }
        }
    }
}

/// A move refused for room before any write of its source waits `Refused`: the queue does not take
/// it again until a change of the configuration, and the next run after one moves it, with no
/// restart. The control: with the room made and no generation, the queue takes nothing.
#[cfg(debug_assertions)]
#[test]
fn a_refused_move_moves_after_a_change_of_the_configuration() {
    let (_dir, manager, live) = wide_move();
    let bound = lab_bound(&manager);
    manager.set_room_for_tests(bound + 1, u64::MAX / 4);
    assert!(matches!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))[0]
            .1,
        MoveOutcome::Refused(_)
    ));
    manager.set_room_for_tests(u64::MAX / 4, u64::MAX / 4);
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 160)),
        []
    );
    super::waits::add_zone_for_tests(&manager, "other", 4, NOW + 170);
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 180));
    assert!(
        matches!(moved[0].1, MoveOutcome::Moved { steps: 2, .. }),
        "{moved:?}"
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
}

/// The checks of a move read each held zone with its replay, as any writer does: the stop of the
/// wait of the moving zone is the move's own. `example.test` has a journal and is held stopped. The
/// control: a writer that is no move meets the stop of the wait of `lab.test` and reads no held
/// zone.
#[test]
fn the_checks_of_a_move_replay_each_held_zone() {
    let (_dir, manager, _live) = waiting();
    manager
        .zones()
        .submit_update(
            crate::command::journal::updates::tests::command(
                "u2",
                crate::command::journal::updates::tests::add("b", 2),
            ),
            UnixSeconds::new(NOW + 110),
        )
        .unwrap();
    manager.locked_for_tests(|locked| {
        locked.stop_zone(&super::waits::example(), "a test holds the zone")
    });
    let applying = manager.hold_applying().unwrap();
    let move_held = manager
        .held_replays(
            &applying,
            crate::command::journal::updates::Writing::SerialMove,
            &lab(),
        )
        .unwrap();
    assert_eq!(move_held.counts_for_tests(), (1, 0));
    let other = manager
        .held_replays(
            &applying,
            crate::command::journal::updates::Writing::RecordChange,
            &lab(),
        )
        .unwrap();
    assert_eq!(other.counts_for_tests(), (0, 0));
}

/// A generation that changes a zone that waits for its move, and serves its staged text, judges it:
/// its serial moves in its text, the wait ends, and no frame goes into its journal. The controls:
/// with no generation, the move moves the records that the start judged through its journal, and a
/// wait for a restart stays through the same generation.
#[cfg(debug_assertions)]
#[test]
fn a_generation_that_serves_a_waiting_zone_ends_its_wait() {
    for between in ["edit", "none", "failed"] {
        let (dir, manager, live) = waiting();
        if between == "failed" {
            let mut held = manager.witness_lock();
            let wait = held.as_mut().unwrap().waits.get_mut(&lab()).unwrap();
            wait.kind = super::super::gate::WaitKind::Failed;
        }
        if between != "none" {
            edit_lab(&manager, 1, 11, NOW + 120);
        }
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        match between {
            "edit" => {
                assert_eq!(moved, [], "{between}");
                assert_eq!(stop_in(&live, "lab-test"), Some(None), "{between}");
                assert_eq!(served(&live, "lab-test").0, 2, "{between}");
                assert_eq!(lab_transactions(&dir), [], "{between}");
            }
            "none" => {
                assert_eq!(
                    moved[0].1,
                    MoveOutcome::Moved {
                        from: Serial::new(1),
                        to: Serial::new(2),
                        steps: 1
                    },
                    "{between}"
                );
                assert_eq!(lab_transactions(&dir), [(1, 2)], "{between}");
            }
            _ => {
                assert_eq!(moved, [], "{between}");
                assert!(stop_in(&live, "lab-test").unwrap().is_some(), "{between}");
                assert!(manager.witness_wait_of(&lab()).is_some(), "{between}");
            }
        }
        let host = if between == "edit" {
            "192.0.2.11"
        } else {
            "192.0.2.9"
        };
        if between != "failed" {
            assert!(
                lab_host(&live).is_some_and(|rdata| rdata.contains(host)),
                "{between}: {:?}",
                lab_host(&live)
            );
        }
    }
}

/// A generation while a zone with a journal waits leaves the head of the wait behind the head of
/// the zone, so the move reads the zone again from its files and its journal, and moves it. The
/// control: with no generation, the move takes the candidate of its wait.
#[test]
fn a_move_after_a_generation_reads_its_zone_again() {
    for between in [true, false] {
        let (_dir, manager, live) = example_waiting(false);
        if between {
            super::waits::add_zone_for_tests(&manager, "other", 4, NOW + 120);
        }
        let kept = {
            let held = manager.witness_lock();
            let wait = held
                .as_ref()
                .unwrap()
                .waits
                .get(&super::waits::example())
                .unwrap();
            manager.head(&super::waits::example()) == wait.head
        };
        assert_eq!(kept, !between);
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        assert!(
            matches!(moved[0].1, MoveOutcome::Moved { steps: 1, .. }),
            "{moved:?}"
        );
        assert_eq!(stop_in(&live, "example-test"), Some(None));
    }
}

/// A plain thaw of a frozen zone behind its row, with an edit ahead of the row, serves the edit:
/// its generation ends the wait, and no `SerialMove` follows. The control: an edit
/// behind the row is refused with the bump, and the zone stays stopped.
#[test]
fn a_plain_thaw_with_an_edit_ahead_of_the_row_ends_the_wait() {
    for ahead in [true, false] {
        let (dir, manager, live) = example_waiting(true);
        let witness = {
            let rows = manager.witness_lock();
            rows.as_ref()
                .unwrap()
                .rows
                .get(&wire("example.test"))
                .unwrap()
                .serial
        };
        let serial = if ahead {
            witness.plus(3)
        } else {
            witness.minus(1)
        }
        .value();
        std::fs::write(
            dir.path().join("config/zones/example-test/records.zone"),
            super::generation::records_at("example.test", serial, 9),
        )
        .unwrap();
        let thawed = super::thaws::thaw(&manager, "example-test", NOW + 120, false);
        match ahead {
            true => {
                thawed.unwrap();
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(served(&live, "example-test").0, witness.plus(3));
                assert!(manager.witness_wait_of(&super::waits::example()).is_none());
                assert_eq!(
                    manager
                        .witness()
                        .run_serial_moves(UnixSeconds::new(NOW + 150)),
                    []
                );
            }
            false => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(refusal.contains("--serial-bump"), "{refusal}");
                assert!(stop_in(&live, "example-test").unwrap().is_some());
            }
        }
    }
}

/// A move that waits for a secondary zone passes it over: the barrier of its kind drops the wait,
/// and no journal and no row of the witness appear under its id. The wait is seeded by hand, as no
/// path of this build queues one for a zone with no copy. Break: the check of the kind taken out
/// of the barrier, where the move then goes on with the zone that the wait holds.
#[test]
fn a_move_that_waits_for_a_secondary_passes_it_over() {
    let (dir, manager, _live) = serving();
    drop(manager);
    // A manager writes the secondary, and the start that follows serves it with no copy.
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(
        &writer,
        "secondary",
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
            content: String::from(
                "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        NOW + 10,
    );
    drop(writer);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let id = zone::ZoneId::new("copy-test").unwrap();
    assert!(live.snapshot().secondaries.contains(&id));
    let published = live.snapshot();
    manager
        .witness_lock()
        .as_mut()
        .expect("the witness is open")
        .waits
        .insert(
            id.clone(),
            crate::command::witness::gate::Wait {
                kind: crate::command::witness::gate::WaitKind::Move,
                reason: Arc::from("seeded by the test"),
                zones: Arc::clone(&published.zones),
                head: None,
                revision: published.revision.value(),
                replayed: None,
            },
        );
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(moved, [(id.clone(), MoveOutcome::Nothing)]);
    assert!(
        manager
            .witness_lock()
            .as_ref()
            .is_some_and(|held| !held.waits.contains_key(&id))
    );
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 160)),
        []
    );
    let zone_state = state_root(&dir).join(crate::ZONES_DIR).join("copy-test");
    assert!(!zone_state.exists(), "{} appeared", zone_state.display());
    drop(manager);
    assert!(row(&rows_of(&dir), "copy.test").is_none());
}

/// The manager over `dir` that takes the kind secondary, with its witness open and the running
/// revision served into `live`, as a start of a build that serves the kind leaves it.
pub(super) fn started_taking(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// The `zone.toml` of the secondary `copy.test`, which holds no copy.
fn copy_test() -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: String::from(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        ),
    }
}

/// The first start, which seeds the witness, and a start after it, which judges each zone at the
/// serve gate, write no row for a secondary with no copy: it holds no serial of its own. The zone
/// beside it gets its row. Break: the skip of a zone with no copy taken out of the seed, and out of
/// the gate, each with the skip of a stopped zone.
#[test]
fn a_start_writes_no_row_for_a_zone_with_no_copy() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(&writer, "secondary", copy_test(), NOW + 10);
    drop(writer);
    for at in [NOW + 100, NOW + 200] {
        let (manager, _live, _witness, replayed) = started(&dir, at, |_| {});
        replayed.unwrap();
        drop(manager);
        let rows = rows_of(&dir);
        assert!(row(&rows, "copy.test").is_none(), "a row at {at}");
        assert!(
            row(&rows, "example.test").is_some(),
            "no row of the primary at {at}"
        );
    }
}

/// A revision that adds a secondary writes no row for it, and `accept` and `raise` find no zone
/// of it at the head. Break: the skip of a zone with no copy taken out of the judgment of a
/// generation, with the skip of a stopped zone; and out of the zones at the head.
#[test]
fn a_revision_and_the_zones_at_the_head_pass_a_zone_with_no_copy_over() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live) = started_taking(&dir, NOW + 100);
    generation(&manager, "secondary", copy_test(), NOW + 110);
    let heads = manager.zones_at_head().unwrap();
    let ids: Vec<&str> = heads.iter().map(|held| held.zone.id().as_str()).collect();
    assert_eq!(ids, ["example-test"]);
    drop(heads);
    drop(manager);
    let rows = rows_of(&dir);
    assert!(row(&rows, "copy.test").is_none());
    assert!(row(&rows, "example.test").is_some());
}

/// A start that finds the witness lost keeps a secondary with no copy stopped `unloaded`, while
/// it stops the primary beside it for the lost history: the witness covers no zone with no serial
/// of its own. Break: the clause of the SOA taken out of the zones that the witness covers.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_a_lost_witness_keeps_a_zone_with_no_copy_unloaded() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(&writer, "secondary", copy_test(), NOW + 10);
    drop(writer);
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (_manager, live, _witness, _replayed) = started(&dir, NOW + 200, |_| {});
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    let primary = stop_in(&live, "example-test").flatten();
    assert!(
        primary
            .as_deref()
            .is_some_and(|reason| reason.contains("witness-history-lost")),
        "{primary:?}"
    );
}

/// `raise` with no `--max-expire` at the apex of a secondary with no copy is refused with words of
/// its own, and writes no audit row: the secondary holds no EXPIRE of its own yet. Break: the arm
/// of a secondary taken out, which gives the words of an apex that no zone serves.
#[cfg(debug_assertions)]
#[test]
fn a_raise_at_a_secondary_with_no_copy_asks_for_the_expire() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(&writer, "secondary", copy_test(), NOW + 10);
    drop(writer);
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    drop(manager);
    let manager = super::commands::stopped(&dir);
    let refused = manager
        .witness()
        .raise_witness(
            "copy.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 200),
        )
        .expect_err("no EXPIRE at the apex");
    let said = refused.to_string();
    assert!(
        said.contains("is served by secondary zone copy-test, which holds no copy yet"),
        "{said}"
    );
    assert!(said.contains("--max-expire"), "{said}");
    let audit = manager.control.audit(UnixSeconds::new(0), 20).unwrap();
    assert!(
        !audit
            .iter()
            .any(|row| matches!(row.origin, tadoru_core::ChangeOrigin::Witness { .. })),
        "{audit:?}"
    );
}
