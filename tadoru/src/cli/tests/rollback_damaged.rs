//! `tadoru config rollback` with the server stopped, where a zone with dynamic updates has a
//! damaged `zone.toml` in the running revision, from the refused start to the start after it. The
//! kinds of damage and of zones are the tests of `config`.

use super::*;
use crate::cli::config_command::rolled_back_offline;
use std::sync::Arc;

/// A start of the server over `roots` in the order of the binary: the witness, the recovery, the
/// check of the running revision, the replay with its publish, and the moves of the witness. What it
/// published, or the error that stops it.
fn a_start(roots: &Roots) -> Result<Arc<settings::Live>, String> {
    config::make_roots(roots).unwrap();
    let _claim = held_as_server(&roots.state.path);
    let now = state::backup::now();
    let live = Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager
        .verified_current()
        .map_err(|error| error.to_string())?
        .unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    manager.witness().run_serial_moves(now);
    Ok(live)
}

/// The serial of `home-arpa` as `live` serves it, and the reason where it is stopped.
fn served(live: &settings::Live) -> (u32, Option<String>) {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .unwrap();
    let serial = zone.held_soa().unwrap().serial.value();
    (serial, zone.stopped().map(str::to_owned))
}

/// A zone that served its updates at serial 4 has a damaged `zone.toml` in the running revision, so
/// the start is refused. The rollback with the server stopped lands. The next start serves the zone
/// at a serial past 4, by the serial witness, so a secondary takes it, and the journal stays.
/// Breaks: the rollback refused as one over a stub; the start without the moves of the witness.
#[test]
fn an_offline_rollback_over_a_damaged_zone_ends_in_a_start_past_the_serial() {
    let (_dir, roots) = adopted();
    a_start(&roots).unwrap();
    journaled(&roots, "home-arpa", "home.arpa");
    let live = a_start(&roots).unwrap();
    assert_eq!(served(&live), (4, None));
    let manager = open(&roots).unwrap();
    let zone = manager.generations().current().unwrap().unwrap().value();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("answers").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Set {
                    path: PathBuf::from("zones/home-arpa/zone.toml"),
                    setting: "enabled".into(),
                    value: "true".into(),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    drop(manager);
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let before = std::fs::read(&journal).unwrap();
    let meta = roots.state.path.join(format!(
        "generations/{}/zones/home-arpa/zone.toml",
        zone + 1
    ));
    std::fs::remove_file(&meta).unwrap();
    std::fs::write(&meta, b"\xff damaged by hand\n").unwrap();
    let refused = a_start(&roots).unwrap_err();
    assert!(
        refused.contains("Roll back to a revision that verifies"),
        "{refused}"
    );

    let said = rolled_back_offline(&roots, zone).unwrap();
    assert!(
        said.contains(&format!("holds what revision {zone} held")),
        "{said}"
    );
    assert_eq!(std::fs::read(&journal).unwrap(), before);
    let live = a_start(&roots).unwrap();
    let (serial, stopped) = served(&live);
    assert_eq!(stopped, None);
    assert!(serial > 4, "serial {serial}");
    // The move past the serial can append to the journal, and takes nothing from it.
    assert!(std::fs::read(&journal).unwrap().starts_with(&before));
}
