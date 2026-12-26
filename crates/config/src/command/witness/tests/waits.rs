//! The checks, the lift and the kinds of the wait of a `SerialMove`.

use super::*;

/// Add the zone `lab.test` at serial `serial`, by the scheme `scheme`.
pub(super) fn add_lab(manager: &ConfigManager, serial: u32, scheme: &str, now: i64) {
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-lab-{now}"),
        Payload::Batch(vec![
            files(
                "zone.toml",
                format!("name = \"lab.test\"\nkind = \"primary\"\nserial = \"{scheme}\"\n"),
            ),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 \
                     300)\n@ IN NS ns.lab.test.\nns IN A 192.0.2.7\n"
                ),
            ),
        ]),
        now,
    );
}

/// The records of `lab.test` at `serial`, with the host `ns` at `192.0.2.<host>`, through a
/// generation.
pub(super) fn edit_lab(manager: &ConfigManager, serial: u32, host: u8, now: i64) {
    generation(
        manager,
        &format!("edit-lab-{serial}-{host}-{now}"),
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/lab-test/records.zone"),
            content: format!(
                "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 300)\n\
                 @ IN NS ns.lab.test.\nns IN A 192.0.2.{host}\n"
            ),
        },
        now,
    );
}

/// The serials before and after each transaction of the journal of `lab-test` in `dir`.
#[cfg(debug_assertions)]
pub(super) fn lab_transactions(dir: &tempfile::TempDir) -> Vec<(u32, u32)> {
    let zones = state_root(dir).join(crate::ZONES_DIR);
    match zone_store::journal::Journal::open_reading(
        &zones,
        &zone::ZoneId::new("lab-test").unwrap(),
    ) {
        Ok((_, reading)) => reading
            .transactions
            .iter()
            .map(|(transaction, _)| {
                (
                    transaction.serial_before.value(),
                    transaction.serial_after.value(),
                )
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// A start of `lab.test` that serves serial 1 and seeded its row, then a hand edit that keeps
/// serial 1 with other records, so the next start judges the zone `MovePast`.
pub(in crate::command) fn waiting() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    add_lab(&manager, 1, "increment", 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    offline(&dir, NOW + 100, |manager| {
        edit_lab(manager, 1, 9, NOW + 100)
    });
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(stop_in(&live, "lab-test").unwrap().is_some());
    (dir, manager, live)
}

/// Turn `lab.test` off or on through a generation, as an edit of its `zone.toml` does.
pub(super) fn switch_lab(manager: &ConfigManager, enabled: bool, now: i64) {
    generation(
        manager,
        &format!("switch-lab-{enabled}-{now}"),
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/lab-test/zone.toml"),
            content: format!(
                "name = \"lab.test\"\nkind = \"primary\"\nserial = \"increment\"\n\
                 enabled = {enabled}\n"
            ),
        },
        now,
    );
}

/// A start of `example.test`, which has a journal from an update, with its row moved ahead of it
/// by hand, so the start makes it wait. Where `frozen`, the zone is frozen before the start.
pub(super) fn example_waiting(frozen: bool) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    example_waiting_with(frozen, false)
}

/// [`example_waiting`], with the zone checkpointed after its update where `checkpointed`, so its
/// journal holds nothing past the files and a missing one is made again rather than lost.
pub(super) fn example_waiting_with(
    frozen: bool,
    checkpointed: bool,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(
            crate::command::journal::updates::tests::command(
                "u1",
                crate::command::journal::updates::tests::add("a", 1),
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    if checkpointed {
        manager
            .zones()
            .checkpoint(
                &example(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(220),
            )
            .unwrap();
    }
    if frozen {
        manager
            .zones()
            .freeze(
                &zone::ZoneId::new("example-test").unwrap(),
                crate::command::tests::id("freeze-1"),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(250),
            )
            .unwrap();
    }
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut ahead = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    ahead.serial = ahead.serial.plus(5);
    store.record(&[state::WitnessWrite::Import(ahead)]).unwrap();
    drop(store);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(stop_in(&live, "example-test").unwrap().is_some());
    (dir, manager, live)
}

/// Add the zone `label.test` at serial `serial`, through a generation.
pub(super) fn add_zone_for_tests(manager: &ConfigManager, label: &str, serial: u32, now: i64) {
    super::add_zone(manager, label, serial, now);
}

/// The id of `lab-test`.
pub(super) fn lab() -> zone::ZoneId {
    zone::ZoneId::new("lab-test").unwrap()
}

/// The id of `example-test`.
pub(super) fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// A judgment under the lock that finds the zone at its row lifts the wait with no move: no frame,
/// no row written, and the zone serves. The control: the same wait with the row as it stood does
/// not lift.
#[cfg(debug_assertions)]
#[test]
fn a_move_whose_zone_is_at_its_row_lifts_its_wait() {
    for at_row in [true, false] {
        let (dir, manager, live) = waiting();
        if at_row {
            let (serial, digest) = {
                let held = manager.witness_lock();
                let wait = held.as_ref().unwrap().waits.get(&lab()).unwrap();
                let zone = wait.candidate(&lab()).unwrap();
                (zone.soa().serial, zone.digest().octets())
            };
            let mut held = manager.witness_lock();
            let row = held
                .as_mut()
                .unwrap()
                .rows
                .get_mut(&wire("lab.test"))
                .unwrap();
            row.serial = serial;
            row.digest = Some(digest);
        }
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        assert_eq!(moved[0].1 == MoveOutcome::Lifted, at_row, "{moved:?}");
        if at_row {
            assert_eq!(stop_in(&live, "lab-test"), Some(None));
            assert_eq!(lab_transactions(&dir), []);
        }
    }
}

/// A waiting zone that a generation turns off waits `Off`, and the queue does no work for it, tick
/// after tick. The control: the generation that turns it on again serves its text, so it moves its
/// serial there and ends the wait, and the queue has nothing left.
#[test]
fn a_waiting_zone_turned_off_takes_no_work_of_the_queue() {
    let (_dir, manager, live) = waiting();
    switch_lab(&manager, false, NOW + 120);
    for at in 0..3 {
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 130 + at)),
            [],
            "tick {at}"
        );
    }
    assert!(manager.witness_wait_of(&lab()).is_some());
    switch_lab(&manager, true, NOW + 140);
    assert!(manager.witness_wait_of(&lab()).is_none());
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150)),
        []
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 2);
}

/// A frozen zone behind its row waits `Frozen`, which the queue skips. A bump of the zone with no
/// edit moves it past its row in the one frame of its thaw, and its generation ends the wait: the
/// zone serves at once, the queue takes nothing, and the journal ends in the freeze and the thaw.
/// The control: a plain thaw of the same zone is refused, names the bump and the serial that it
/// writes, and the zone stays stopped.
#[test]
fn a_bump_of_a_stopped_frozen_zone_with_no_edit_serves_again() {
    for bump in [true, false] {
        let (dir, manager, live) = example_waiting(true);
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 110)),
            []
        );
        let witness = super::generation::manager_rows(&manager)
            .rows
            .iter()
            .find(|row| row.apex == wire("example.test"))
            .unwrap()
            .serial;
        let thawed = super::thaws::thaw(&manager, "example-test", NOW + 120, bump);
        match bump {
            true => {
                thawed.unwrap();
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(served(&live, "example-test").0, witness.plus(1));
                assert!(manager.witness_wait_of(&example()).is_none());
                assert_eq!(
                    manager
                        .witness()
                        .run_serial_moves(UnixSeconds::new(NOW + 150)),
                    []
                );
                let frames = super::thaws::frames_of(&dir, "example-test");
                assert_eq!(
                    frames[frames.len() - 2..],
                    [
                        (
                            zone::journal::Kind::Freeze,
                            witness.minus(5).value(),
                            witness.minus(5).value()
                        ),
                        (
                            zone::journal::Kind::Thaw,
                            witness.minus(5).value(),
                            witness.plus(1).value()
                        )
                    ]
                );
                assert!(
                    super::thaws::root_text(&dir, "example-test")
                        .contains(&format!("( {} 3600", witness.plus(1)))
                );
            }
            false => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(
                    refusal.contains(&format!(
                        "tadoru zone thaw example-test --serial-bump`, which writes serial {}",
                        witness.plus(1)
                    )),
                    "{refusal}"
                );
                assert!(stop_in(&live, "example-test").unwrap().is_some());
                assert!(manager.witness_wait_of(&example()).is_some());
            }
        }
    }
}

/// A waiting zone that another stop of this process holds gets no journal made again: the checks
/// come before the repair of a missing journal. The control: the same zone with no other stop gets
/// its missing journal made again before its move.
#[test]
fn a_stopped_waiting_zone_gets_no_journal_made_again() {
    for stopped in [true, false] {
        let (dir, manager, _live) = example_waiting_with(false, true);
        if stopped {
            manager
                .locked_for_tests(|locked| locked.stop_zone(&example(), "a test stops the zone"));
        }
        let path = journal(&dir);
        std::fs::remove_file(&path).unwrap();
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        assert_eq!(
            matches!(moved[0].1, MoveOutcome::Stopped(_)),
            stopped,
            "{moved:?}"
        );
        assert_eq!(path.exists(), !stopped, "{moved:?}");
    }
}

/// A row of a change of records that a start left for a later build never settles in this process,
/// so the move stops its zone with the reason of the row, which names the way out. The control: the
/// same move with no such row does not stop for it.
#[test]
fn a_row_left_for_a_later_build_stops_the_waiting_zone() {
    for held in [true, false] {
        let (_dir, manager, live) = example_waiting(false);
        if held {
            manager.owed.lock().unwrap().insert(
                Some(example()),
                crate::command::Owed::started(
                    crate::command::tests::id("rc:held"),
                    crate::command::Until::LaterBuild,
                ),
            );
        }
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150));
        let stop = stop_in(&live, "example-test").unwrap();
        match held {
            true => {
                assert!(
                    matches!(&moved[0].1, MoveOutcome::Stopped(reason)
                        if reason.contains("rc:held") && reason.contains("later build")),
                    "{moved:?}"
                );
                assert!(stop.is_some());
                assert!(manager.witness_wait_of(&example()).is_none());
            }
            false => assert!(!matches!(moved[0].1, MoveOutcome::Stopped(_)), "{moved:?}"),
        }
    }
}
