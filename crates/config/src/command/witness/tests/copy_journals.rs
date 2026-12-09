//! A secondary over a trace of a journal under its id, beside the load of a copy: the stop of the
//! start over that journal holds against a load of the secondary itself, and a load of another
//! secondary reads it as stopped, with no read of that journal.

use super::copies::*;
use super::*;
use crate::command::copies::LoadRefused;

/// The words of the stop of a secondary over a journal of a primary.
const OVER_A_JOURNAL: &str =
    "this secondary zone is at an id that holds the journal of a primary zone";

/// Put a journal file that no read can open under the id `id` in `dir`: its mode lets nobody read
/// it, so a reader of it fails rather than stops the zone for damage.
fn unreadable_journal_under(dir: &tempfile::TempDir, id: &str) {
    use std::os::unix::fs::PermissionsExt;
    let place = state_root(dir).join(crate::zones::DIR).join(id);
    let file = place.join(zone_store::journal::FILE);
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(&file, b"a journal of a primary").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads a file of mode 0000, so a reader of it stops the zone for damage, and the test
    // passes without telling a read of that journal from none.
    if rustix::process::geteuid().is_root() {
        eprintln!(
            "as root, a journal of mode 0000 reads, so this test does not tell a read of it from \
             no read"
        );
    }
}

/// The stop of the zone `id` that `live` serves.
fn stop_of(live: &Live, id: &str) -> Option<String> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .and_then(|zone| zone.stopped().map(str::to_owned))
}

/// A load of a secondary that the start stopped over a journal under its id is refused, with the
/// words of that stop, and the zone stays stopped, with no copy served. A later start stops it the
/// same way. The control: the load before the journal came served the copy. Break: a load lifts
/// every stop of its zone, where the copy serves over the journal until the next revision stops
/// it again.
#[test]
fn a_load_does_not_lift_the_stop_over_a_journal() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    drop(manager);
    unreadable_journal_under(&dir, "copy-test");
    let (manager, live) = start(&dir, NOW + 300);
    let stop = stop_of(&live, "copy-test");
    assert!(
        stop.as_deref()
            .is_some_and(|stop| stop.contains(OVER_A_JOURNAL)),
        "{stop:?}"
    );
    let loaded = load(&manager, copy_of(6, ""), NOW + 400);
    assert!(
        matches!(&loaded, Err(LoadRefused::Held(error)) if error.to_string().contains(OVER_A_JOURNAL)),
        "{loaded:?}"
    );
    assert_eq!(stop_of(&live, "copy-test"), stop);
    drop(manager);
    let (_manager, live) = start(&dir, NOW + 500);
    let again = stop_of(&live, "copy-test");
    assert!(
        again
            .as_deref()
            .is_some_and(|stop| stop.contains(OVER_A_JOURNAL)),
        "{again:?}"
    );
}

/// A load of one secondary beside another secondary that the start stopped over a journal that
/// does not read: the load reads the other as stopped, with no read of that journal, and serves
/// its copy. Break: drop the arm of a secondary from `held_replays`, where the read of that journal
/// refuses every load of another zone.
#[test]
fn a_load_beside_a_secondary_over_a_journal_serves() {
    let (dir, manager, _live) = secondary();
    let third = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/third-test/zone.toml"),
        content: String::from(
            "name = \"third.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        ),
    };
    generation(&manager, "third", third, NOW + 150);
    drop(manager);
    unreadable_journal_under(&dir, "third-test");
    let (manager, live) = start(&dir, NOW + 300);
    let stop = stop_of(&live, "third-test");
    assert!(
        stop.as_deref()
            .is_some_and(|stop| stop.contains(OVER_A_JOURNAL)),
        "{stop:?}"
    );
    load(&manager, copy_of(5, ""), NOW + 400).expect("the load of the other secondary");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(stop_of(&live, "third-test"), stop);
}
