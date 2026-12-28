//! The commands with the server stopped over a zone whose first updates came after the last
//! revision, from the command to two starts after it. No revision marks the journal of such a zone,
//! so the start cannot move its serial, and the command has to.

use super::*;
use crate::cli::config_command::rolled_back_offline;
use std::sync::Arc;

/// A start of the server over `roots` in the order of the binary: the witness, the recovery, the
/// check of the running revision, the replay with its publish, and the moves of the witness. `then`
/// is what the server does before it stops. Gives what it published.
fn a_start(roots: &Roots, then: impl FnOnce(&ConfigManager)) -> Arc<settings::Live> {
    let _claim = held_as_server(&roots.state.path);
    let now = state::backup::now();
    let live = Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    manager.witness().run_serial_moves(now);
    then(&manager);
    live
}

/// The serial of `home.arpa` after a start, or the reason that stops the zone.
fn served(roots: &Roots) -> Result<u32, String> {
    let live = a_start(roots, |_| ());
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .expect("the zone is there");
    match zone.stopped() {
        None => Ok(zone.held_soa().unwrap().serial.value()),
        Some(reason) => Err(reason.to_owned()),
    }
}

/// Revision 2 makes `home.arpa` at serial 1, revision 3 changes a setting of it, and then a server
/// takes `updates` updates. `marked` puts one update before revision 3, which marks the journal then.
fn with_updates(marked: bool, updates: u8) -> (tempfile::TempDir, Roots) {
    const LABELS: [&str; 3] = ["x", "y", "z"];
    let zone = ("home-arpa", "home.arpa");
    let (dir, roots) = adopted();
    a_start(&roots, |_| ());
    drop(dynamic(&roots, zone.0, zone.1));
    a_start(&roots, |manager| {
        if marked {
            one_update(manager, zone, "first", "w", 9);
        }
    });
    let set = config::Payload::Set {
        path: PathBuf::from("zones/home-arpa/zone.toml"),
        setting: "enabled".into(),
        value: "true".into(),
    };
    let command = config::Command {
        id: config::CommandId::new("set").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: set,
    };
    let made = open(&roots).unwrap().submit(command, UnixSeconds::new(300));
    assert_eq!(made.unwrap().revision, Revision::new(3));
    a_start(&roots, |manager| {
        for (last, label) in (10..).zip(LABELS).take(usize::from(updates)) {
            one_update(manager, zone, label, label, last);
        }
    });
    (dir, roots)
}

/// A rollback to the revision that made the zone serves at the serial after the last one, at each
/// of two starts, and prints the move. It does so whether a revision marks the journal or not. The
/// control: a zone with no update keeps its serial, and the command prints no move. Break: the
/// rollback counts from the files alone, which stops the unmarked zone.
#[test]
fn a_rollback_over_the_first_updates_serves_past_them() {
    for (marked, updates) in [(false, 1), (false, 3), (true, 0), (true, 3), (false, 0)] {
        let case = format!("marked {marked}, {updates} updates after the revision");
        let (_dir, roots) = with_updates(marked, updates);
        let last = 1 + u32::from(updates) + u32::from(marked);
        assert_eq!(served(&roots), Ok(last), "{case}");
        let said = rolled_back_offline(&roots, 2).unwrap();
        let moved = last != 1;
        let next = if moved { last + 1 } else { 1 };
        let mut expected = String::from("revision 4 holds what revision 2 held\n");
        if moved {
            expected.push_str(&format!(
                "zone home-arpa: the serial in records.zone goes from 1 to {next}, past the serials \
                 that the zone served\n"
            ));
        }
        assert_eq!(said, expected, "{case}");
        for start in ["the first start", "the second start"] {
            assert_eq!(served(&roots), Ok(next), "{case}: {start}");
        }
    }
}

/// `zone delete` over a stopped server has no command, so the zone goes with a batch, and
/// `zone import --name` makes it again over its journal. The import moves the serial past the one
/// that the zone served.
#[test]
fn an_import_over_a_kept_journal_serves_past_the_first_updates() {
    let (dir, roots) = with_updates(false, 3);
    let gone = |name: &str| config::Payload::DeleteFile {
        path: PathBuf::from(format!("zones/home-arpa/{name}")),
    };
    let command = config::Command {
        id: config::CommandId::new("delete").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
    };
    open(&roots)
        .unwrap()
        .submit(command, UnixSeconds::new(400))
        .unwrap();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    for start in ["the first start", "the second start"] {
        assert_eq!(served(&roots), Ok(5), "{start}");
    }
}

/// The two commands that the reason of a stop names lift it, for a zone listed as unmarked whose
/// files are behind the serial witness, as the rollback of an older build left it. Each start before
/// them stops it. After each of them the zone serves its files, and the updates stay out of it.
#[test]
fn the_reason_of_an_unmarked_zone_names_the_commands_that_lift_the_stop() {
    for command in ["remake", "checkpoint"] {
        let (_dir, roots) = with_updates(false, 3);
        let row = the_row(&roots);
        // An older build read no row, so it kept the serial 1 of the old revision.
        rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
            .unwrap()
            .execute_batch("DELETE FROM witness")
            .unwrap();
        rolled_back_offline(&roots, 2).unwrap();
        put_row(&roots, row);
        for start in ["the first start", "the second start"] {
            let stop = served(&roots).expect_err(start);
            for part in [
                "zone home-arpa is listed as unmarked",
                "`tadoru zone journal remake home-arpa` keeps the files",
                "`tadoru zone checkpoint home-arpa` keeps the files",
            ] {
                assert!(stop.contains(part), "{command}, {start}: {part} in {stop}");
            }
        }
        match command {
            "remake" => crate::cli::zone_command::remake_journal(&roots, "home-arpa").map(drop),
            _ => crate::cli::zone_command::checkpoint_zone(&roots, "home-arpa"),
        }
        .unwrap();
        assert_eq!(served(&roots), Ok(5), "{command}");
        let live = a_start(&roots, |manager| {
            one_update(manager, ("home-arpa", "home.arpa"), "later", "q", 20);
        });
        let snapshot = live.load();
        let holds = |label: &str| {
            snapshot.zones.iter().any(|zone| {
                zone.holds()
                    .any(|record| record.name.to_string().starts_with(label))
            })
        };
        assert!(holds("q.") && !holds("x."), "{command}");
    }
}

/// The row of `home.arpa`, which is the only one.
fn the_row(roots: &Roots) -> state::WitnessRow {
    let store = state::testing::witness(&roots.state.path).unwrap();
    store.read_all().unwrap().rows.remove(0)
}

/// Write `row` by hand.
fn put_row(roots: &Roots, row: state::WitnessRow) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    store.record(&[state::WitnessWrite::Import(row)]).unwrap();
}
