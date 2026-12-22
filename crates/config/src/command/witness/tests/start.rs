//! The start in its final order: the witness,
//! the recovery, the adoption, the pass over the configuration root, the replay with the serve
//! gate and its publish, then the moves of the serial witness, as `tadoru` runs them.

#[cfg(debug_assertions)]
use super::generation::records_at;
#[cfg(debug_assertions)]
use super::thaws::frames_of;
use super::thaws::{freeze, thaw};
use super::*;
use crate::command::witness::MoveOutcome;
#[cfg(debug_assertions)]
use dns_proto::Serial;

/// A start over `dir` at `now` in the order of the binary: the witness, the recovery, the
/// adoption, the pass of the start over the configuration root, the replay and its publish, then
/// the moves that wait. It gives the manager, the live snapshot and the outcome of each move.
pub(super) fn a_start(
    dir: &tempfile::TempDir,
    now: i64,
) -> (
    Arc<ConfigManager>,
    Arc<Live>,
    Vec<(zone::ZoneId, MoveOutcome)>,
) {
    let live = Arc::new(Live::starting());
    let manager = Arc::new(
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live)),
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
    let moved = manager.witness().run_serial_moves(UnixSeconds::new(now));
    (manager, live, moved)
}

/// What a start may not change where nothing changed: each row of the witness, each journal of
/// the state root byte for byte, the count of the commands of the ledger, and the serial that
/// each zone serves, with whether it is stopped.
#[cfg(debug_assertions)]
type Kept = (
    Vec<WitnessRow>,
    Vec<(String, Vec<u8>)>,
    i64,
    Vec<(String, u32, bool)>,
);

#[cfg(debug_assertions)]
fn kept(dir: &tempfile::TempDir, manager: &ConfigManager, live: &Live) -> Kept {
    let mut journals = Vec::new();
    for entry in std::fs::read_dir(state_root(dir).join(crate::ZONES_DIR)).unwrap() {
        let path = entry.unwrap().path().join(zone_store::journal::FILE);
        if let Ok(bytes) = std::fs::read(&path) {
            journals.push((path.display().to_string(), bytes));
        }
    }
    journals.sort();
    let commands = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM commands", [], |row| row.get(0))
        .unwrap();
    let mut zones: Vec<(String, u32, bool)> = live
        .load()
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| {
            (
                zone.id().to_string(),
                zone.soa().serial.value(),
                zone.stopped().is_some(),
            )
        })
        .collect();
    zones.sort();
    (rows_of(dir).rows, journals, commands, zones)
}

/// The files of the zone `inc-test` at `inc.test`, whose `records.zone` an `$INCLUDE` line
/// splits.
#[cfg(debug_assertions)]
fn included() -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
        content,
    };
    Payload::Batch(vec![
        file(
            "zone.toml",
            String::from("name = \"inc.test\"\nkind = \"primary\"\n"),
        ),
        file(
            "records.zone",
            format!("{}$INCLUDE hosts.zone\n", records_at("inc.test", 4, 4)),
        ),
        file("hosts.zone", String::from("host IN A 192.0.2.99\n")),
    ])
}

/// The open of the witness writes its quarantine rows with the gate held, and publishes no view of
/// the zones: only a writer that lets the gate go publishes one, and nothing published yet.
/// Break: the open takes the gate as a writer does, whose release publishes the view.
#[test]
fn the_open_of_the_witness_publishes_no_view_of_the_zones() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    assert!(manager.zones().zone_view().is_none());
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW))
        .unwrap();
    assert!(
        manager.zones().zone_view().is_none(),
        "the open of the witness published a view"
    );
}

/// A start with nothing changed writes no row, no journal frame and no revision, and each SOA keeps
/// its serial. The zones: a static zone, a dynamic zone with three journal transactions, a zone
/// that an `$INCLUDE` splits, and a frozen zone. Two starts after the first change nothing.
///
/// The control: a record of the static zone changed by hand in the configuration root with the
/// server stopped, and its serial kept. The next start adopts the edit and moves its serial once,
/// from 5 to 6, in its own text: the root holds 6, the row holds 6, the ledger one more command,
/// and the zone has no journal, so no `SerialMove` moved it. The start after it changes nothing.
#[cfg(debug_assertions)]
#[test]
fn a_start_with_nothing_changed_writes_no_row_no_frame_and_no_revision() {
    let (dir, manager, _live) = serving();
    for (name, last) in [("u1", 1), ("u2", 2), ("u3", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(name, last)), UnixSeconds::new(200))
            .unwrap();
    }
    add_zone(&manager, "lab", 5, 210);
    add_zone(&manager, "ice", 7, 220);
    generation(&manager, "inc", included(), 230);
    drop(manager);
    let (manager, live, moved) = a_start(&dir, NOW);
    assert_eq!(moved, Vec::new());
    freeze(&manager, "ice-test", NOW + 10);
    drop((manager, live));
    let (manager, live, moved) = a_start(&dir, NOW + 100);
    assert_eq!(moved, Vec::new());
    let first = kept(&dir, &manager, &live);
    assert_eq!(
        first.3,
        vec![
            (String::from("example-test"), 4, false),
            (String::from("ice-test"), 7, false),
            (String::from("inc-test"), 4, false),
            (String::from("lab-test"), 5, false),
        ]
    );
    assert!(
        live.load()
            .zones
            .iter()
            .any(|zone| zone.id().as_str() == "ice-test" && zone.frozen().is_some())
    );
    drop((manager, live));
    for now in [NOW + 200, NOW + 300] {
        let (manager, live, moved) = a_start(&dir, now);
        assert_eq!(moved, Vec::new());
        assert_eq!(kept(&dir, &manager, &live), first, "a start at {now}");
    }

    // The control: a record changed by hand, and the serial kept.
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("lab.test", 5, 9),
    )
    .unwrap();
    let (manager, live, moved) = a_start(&dir, NOW + 400);
    assert_eq!(
        moved,
        Vec::new(),
        "the edit moved in its text, with no SerialMove"
    );
    let after = kept(&dir, &manager, &live);
    assert_eq!(served(&live, "lab-test").0, 6);
    assert_eq!(
        super::thaws::root_text(&dir, "lab-test"),
        records_at("lab.test", 6, 9)
    );
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(5), Serial::new(6)))
    );
    assert_eq!(after.2, first.2 + 1, "one revision for the edit");
    assert_eq!(
        after.1, first.1,
        "no journal frame, and no journal of lab-test"
    );
    drop((manager, live));
    let (manager, live, moved) = a_start(&dir, NOW + 500);
    assert_eq!(moved, Vec::new());
    assert_eq!(kept(&dir, &manager, &live), after);
}

/// A dynamic zone exactly 2^31 from its row moves at its start, by the moves that run after the
/// publish, in a plan of two steps: `example.test` serves 2 after one update, and its row is put
/// at F = W = 2 + 2^31, so the candidate is undefined against it. The start moves it to
/// W + 1 = 2^31 + 3 by `increment`, through the middle step, and serves. The next start judges
/// `Same` and moves nothing. The control: the row put at F = W = 2 - (2^31 - 1), so the candidate
/// lies 2^31 - 1 ahead of it: the start writes its row and moves nothing.
#[cfg(debug_assertions)]
#[test]
fn a_dynamic_zone_2_pow_31_from_its_row_moves_at_its_start_in_two_steps() {
    for undefined in [true, false] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        let (manager, live, _) = a_start(&dir, NOW);
        assert_eq!(served(&live, "example-test").0, 2);
        drop((manager, live));
        let at = match undefined {
            true => 2u32.wrapping_add(1 << 31),
            false => 2u32.wrapping_sub((1 << 31) - 1),
        };
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut held = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        (held.first, held.serial) = (Serial::new(at), Serial::new(at));
        store.write_row_as_is(&held).unwrap();
        drop(store);
        let frames = frames_of(&dir, "example-test").len();
        let (manager, live, moved) = a_start(&dir, NOW + 100);
        match undefined {
            true => {
                assert_eq!(
                    moved,
                    vec![(
                        zone::ZoneId::new("example-test").unwrap(),
                        MoveOutcome::Moved {
                            from: Serial::new(2),
                            to: Serial::new(2_147_483_651),
                            steps: 2
                        }
                    )]
                );
                assert_eq!(served(&live, "example-test").0, 2_147_483_651);
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(frames_of(&dir, "example-test").len(), frames + 2);
            }
            false => {
                assert_eq!(moved, Vec::new());
                assert_eq!(served(&live, "example-test").0, 2);
                assert_eq!(frames_of(&dir, "example-test").len(), frames);
                assert_eq!(
                    row(&rows_of(&dir), "example.test").map(|row| (row.first, row.serial)),
                    Some((Serial::new(at), Serial::new(2)))
                );
            }
        }
        drop((manager, live));
        let before = frames_of(&dir, "example-test").len();
        let (manager, live, moved) = a_start(&dir, NOW + 200);
        assert_eq!(moved, Vec::new(), "undefined {undefined}");
        assert_eq!(frames_of(&dir, "example-test").len(), before);
        drop((manager, live));
    }
}

/// A frozen zone behind its row is published stopped at its start, and the moves of the start do
/// not move it, since a freeze holds every writer: it answers SERVFAIL for every name, its SOA
/// included (`pipeline`, `a_stopped_zone_answers_servfail`). `tadoru zone thaw --serial-bump`
/// then serves it past its row. The control: the same frozen zone at its row serves frozen.
#[test]
fn a_frozen_zone_behind_its_row_is_stopped_until_its_bump() {
    for behind in [true, false] {
        let (dir, manager, _live) = serving();
        add_zone(&manager, "lab", 3, 110);
        drop(manager);
        let (manager, live, _) = a_start(&dir, NOW);
        freeze(&manager, "lab-test", NOW + 10);
        if behind {
            super::thaws::raise_row(&manager, "lab.test", 9);
        }
        drop((manager, live));
        let (manager, live, moved) = a_start(&dir, NOW + 100);
        assert_eq!(moved, Vec::new(), "behind {behind}");
        let stop = stop_in(&live, "lab-test").unwrap();
        match behind {
            true => {
                assert!(
                    stop.as_deref()
                        .is_some_and(|reason| reason
                            .contains("Run `tadoru zone thaw lab-test --serial-bump`")),
                    "{stop:?}"
                );
                thaw(&manager, "lab-test", NOW + 120, true).unwrap();
                assert_eq!(stop_in(&live, "lab-test"), Some(None));
                assert_eq!(served(&live, "lab-test").0, 10);
            }
            false => {
                assert_eq!(stop, None);
                assert!(
                    live.load()
                        .zones
                        .iter()
                        .any(|zone| zone.id().as_str() == "lab-test" && zone.frozen().is_some())
                );
            }
        }
    }
}
