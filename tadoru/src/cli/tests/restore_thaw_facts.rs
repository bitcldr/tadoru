//! A thaw that waits while the facts of the signing are lost, and a key file does not say its name. No
//! start appends such a thaw, so no refusal gives a start alone as the way on.

use super::*;

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::sync::Arc;

use super::restore_frozen::{ArchiveAt, Kind, orphan_or_waiting};
use crate::cli::restore::restore;
use crate::cli::witness;
use crate::cli::zone_command::{ZoneWitnessCommand, zone_text};

/// The place of the key file of the zone, as each refusal names it.
const KEY_FILE: &str = "secrets/dnssec/home-arpa/keys.toml";

/// What a refusal says of a thaw that a start leaves. A preview names the key file for its own sake too.
const LEFT: &str = "no start appends it while the facts of the signing are lost";

/// Put `octets` at the key file of the zone, as the server does: owner-only.
fn put_key(roots: &Roots, octets: &[u8]) {
    let path = roots.state.path.join(KEY_FILE);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path.parent().unwrap()).unwrap();
    std::fs::write(&path, octets).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A start of the server with the key files of the state root, as the binary makes it.
fn a_start(roots: &Roots) {
    config::make_roots(roots).unwrap();
    let claim = Arc::new(crate::cli::tests::owned(&roots.state.path));
    let now = state::backup::now();
    let live = Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    let keys = front::secrets::DnssecFiles::opener(claim);
    let manager = config::with_key_files(manager, keys);
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
}

fn waits(roots: &Roots) -> bool {
    let manager = open(roots).unwrap();
    manager.zones().waiting_thaw().unwrap().is_some()
}

/// What each command that a waiting thaw refuses says with the server stopped.
fn said(roots: &Roots, archive: &Path) -> [(&'static str, String); 7] {
    let apex = || String::from("home.arpa");
    let accept = ZoneWitnessCommand::Accept { max_expire: None };
    let raise = ZoneWitnessCommand::Raise {
        apex: apex(),
        serial: 9,
        max_expire: None,
        old_serials: None,
    };
    let reset = ZoneWitnessCommand::Reset { apex: apex() };
    let error = |ran: Result<(), String>| ran.err().unwrap_or_default();
    let stated = witness::settle_freeze(roots, "home-arpa", config::Stated::NotFrozen);
    [
        ("accept", error(witness::run(roots, accept))),
        ("raise", error(witness::run(roots, raise))),
        ("reset", error(witness::run(roots, reset))),
        ("settle-freeze", error(stated.map(drop))),
        ("export", error(zone_text(roots, "home-arpa").map(drop))),
        ("preview", super::restore_frozen::previewed(roots, archive)),
        (
            "restore",
            error(restore(roots, archive, None, true, "0.1.0")),
        ),
    ]
}

/// The append of a thaw failed, and the state file then lost the facts of the signing. While the key
/// file of the zone is damaged, a start leaves the thaw. Before that start and after it, each command
/// names the key file, and none gives a start alone as the way on. With a good key file, each of them
/// asks for one start, which appends the thaw, and then none of them refuses for a thaw.
/// Breaks: the words of a start in one of the commands. The key files are not read with the server
/// stopped. The restore gives the manager no key files.
#[test]
fn no_refusal_sends_the_operator_to_a_start_that_leaves_the_thaw() {
    let (_dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let start_alone = ["Start the server once", "Start the server first"];
    for (command, said) in said(&roots, &archive) {
        let asks = start_alone.iter().any(|words| said.contains(words));
        assert!(asks && !said.contains(LEFT), "{command}: {said}");
    }
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute("UPDATE store SET signing_lost = 7 WHERE one = 1", [])
        .unwrap();
    put_key(&roots, b"no key file");
    for starts in [0, 1] {
        if starts == 1 {
            a_start(&roots);
        }
        assert!(waits(&roots));
        for (command, said) in said(&roots, &archive) {
            assert!(
                said.contains(LEFT)
                    && said.contains(KEY_FILE)
                    && said.contains("Once a start appended the thaw"),
                "{command}, {starts}: {said}"
            );
            let asks = start_alone.iter().any(|words| said.contains(words));
            assert!(!asks, "{command}, {starts}: {said}");
        }
    }

    let apex = dns_proto::Name::from_text("home.arpa").unwrap();
    put_key(&roots, &config::key_file_for_tests(&apex).0);
    for (command, said) in said(&roots, &archive) {
        let asks = start_alone.iter().any(|words| said.contains(words));
        assert!(asks && !said.contains(LEFT), "{command}: {said}");
    }
    a_start(&roots);
    assert!(!waits(&roots));
    for (command, said) in said(&roots, &archive) {
        assert!(
            !said.contains("thaws the zone") && !said.contains("a thaw of zone"),
            "{command}: {said}"
        );
    }
}
