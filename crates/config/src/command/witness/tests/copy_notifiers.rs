//! Who can notify a secondary across the life of its copy: the primaries and the `notify_from` of
//! the `zone.toml` in force reach the zone that the set serves, and the zone of the copy that the
//! book holds, through a revision that keeps the copy, a stop and a serve again, a restart with the
//! copy on the disk, a removal and a remake, and a change of kind. The values of a file before
//! never outlive the revision that changes them.

use super::copies::*;
use super::copy_steps::one_zone;
use super::*;
use crate::command::copies::{CheckDone, CopyExpired};
use zone_store::secondary_copies::Checked;

/// The primaries and the own `notify_from` of a zone, as text.
type Named = (Vec<String>, Option<Vec<String>>);

fn named(notifiers: &zone::Notifiers) -> Named {
    let primaries = notifiers.primaries().iter().map(ToString::to_string);
    let from = notifiers
        .from()
        .map(|nets| nets.iter().map(ToString::to_string).collect());
    (primaries.collect(), from)
}

/// Who can notify `copy.test` in the set that `live` serves: `None` where the set holds no such
/// zone, `Some(None)` where the zone holds no notifiers.
fn served(live: &Live) -> Option<Option<Named>> {
    let snapshot = live.snapshot();
    let zone = snapshot.zones.iter().find(|zone| zone.id() == &copy_id())?;
    Some(zone.overrides().notifiers().map(named))
}

/// Who can notify `copy.test` in the zone of the copy that the book holds, where it holds one.
fn booked(manager: &ConfigManager) -> Option<Option<Named>> {
    let held = manager.zones().held_copy(&copy_id())?;
    Some(held.copy().zone().overrides().notifiers().map(named))
}

/// `primaries` with their port, and `from` where the zone names its own list.
fn expect(primaries: &[&str], from: Option<&[&str]>) -> Option<Option<Named>> {
    let primaries = primaries.iter().map(|at| format!("{at}:53")).collect();
    let from = from.map(|nets| nets.iter().map(|net| String::from(*net)).collect());
    Some(Some((primaries, from)))
}

/// The `zone.toml` of `copy.test` with `lines` after its name.
fn meta(lines: &str) -> Payload {
    meta_with(&format!("name = \"copy.test\"\n{lines}"))
}

/// A check of serial `serial` at the primary `from` that worked at `now`, with the deadline of a
/// week.
fn check_at(serial: u32, from: &str, now: i64) -> Checked {
    Checked::new(
        Serial::new(serial),
        at(now),
        at(now + i64::from(WEEK)),
        from.parse().unwrap(),
    )
}

/// A revision that changes the primaries keeps the copy and renews its zone: the zone of the set
/// and the zone of the book take the new primaries and the new `notify_from`, in a new zone with
/// the records and the digest of the copy. A revision after it that drops `notify_from` gives back
/// the list of `[zones]` (`None`). The copy serves on at its serial throughout. The control: before
/// the revisions, the zone takes NOTIFY from 192.0.2.53 alone. Break: the notifiers left out of
/// the values that a kept copy compares, so the copy keeps its zone and the primary of the file
/// before.
#[test]
fn a_revision_gives_a_kept_copy_its_new_notifiers() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(served(&live), expect(&["192.0.2.53"], None));
    assert_eq!(booked(&manager), served(&live));
    let before = manager.zones().held_copy(&copy_id()).unwrap();
    generation(
        &manager,
        "new-primary",
        meta("primaries = [\"192.0.2.54\"]\nnotify_from = [\"10.9.0.0/24\"]\n"),
        NOW + 250,
    );
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let renewed = manager.zones().held_copy(&copy_id()).unwrap();
    assert!(!Arc::ptr_eq(
        renewed.copy().shared_zone(),
        before.copy().shared_zone()
    ));
    assert_eq!(renewed.digest(), before.digest());
    assert_eq!(
        renewed.copy().zone().digest(),
        before.copy().zone().digest()
    );
    assert_eq!(
        served(&live),
        expect(&["192.0.2.54"], Some(&["10.9.0.0/24"]))
    );
    assert_eq!(booked(&manager), served(&live));
    assert!(one_zone(&manager, &live));
    generation(
        &manager,
        "no-notify-from",
        meta("primaries = [\"192.0.2.54\"]\n"),
        NOW + 260,
    );
    assert_eq!(served(&live), expect(&["192.0.2.54"], None));
    assert_eq!(booked(&manager), served(&live));
}

/// A revision that changes the primaries of a stopped copy keeps the copy stopped with the new
/// primaries, and a check at the new primary that works serves it again with them. The control: the stop holds the
/// primary of the file before. Break: the stopped zone kept with the values of the file before.
#[test]
fn a_stopped_copy_takes_its_new_notifiers_and_serves_again_with_them() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    assert_eq!(served(&live), expect(&["192.0.2.53"], None));
    generation(
        &manager,
        "new-primary",
        meta("primaries = [\"192.0.2.54\"]\nnotify_from = [\"10.9.0.0/24\"]\n"),
        NOW + 250,
    );
    let stopped = standing(&manager, &live).0;
    assert!(matches!(stopped, Some((5, Some(_)))), "{stopped:?}");
    assert_eq!(
        served(&live),
        expect(&["192.0.2.54"], Some(&["10.9.0.0/24"]))
    );
    let again = manager.zones().checked(
        &copy_id(),
        &check_at(5, "192.0.2.54:53", NOW + 300),
        NOW + 300,
    );
    assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(
        served(&live),
        expect(&["192.0.2.54"], Some(&["10.9.0.0/24"]))
    );
    assert_eq!(booked(&manager), served(&live));
}

/// A start that reads the copy on the disk serves it with the notifiers of the `zone.toml` in
/// force, and a revision written while the server was down counts: the copy came from 192.0.2.53,
/// and the start serves it with 192.0.2.54. The control: the run before served 192.0.2.53. Break:
/// the start that serves the copy with the values that it was read with.
#[test]
fn a_restart_serves_the_stored_copy_with_the_notifiers_in_force() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(served(&live), expect(&["192.0.2.53"], None));
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_secondaries();
    writer.recover(NOW + 300).unwrap();
    generation(
        &writer,
        "new-primary",
        meta("primaries = [\"192.0.2.54\"]\nnotify_from = []\n"),
        NOW + 310,
    );
    drop(writer);
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(served(&live), expect(&["192.0.2.54"], Some(&[])));
    assert_eq!(booked(&manager), served(&live));
}

/// A secondary removed and made again at its apex holds the primaries of its new file and no
/// copy, and a zone of another kind at its id holds no notifiers. The control: the secondary
/// before took NOTIFY from 192.0.2.53. Break: the zone of a removed secondary kept in the book, so
/// the remake serves it with the primary of the file before.
#[test]
fn a_removal_a_remake_and_a_change_of_kind_hold_the_notifiers_of_the_new_file() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    assert_eq!(served(&live), expect(&["192.0.2.53"], None));
    let toml = || std::path::PathBuf::from("zones/copy-test/zone.toml");
    generation(
        &manager,
        "remove",
        Payload::DeleteFile { path: toml() },
        NOW + 250,
    );
    assert_eq!(served(&live), None);
    assert_eq!(booked(&manager), None);
    generation(&manager, "remake", copy_meta(&["192.0.2.54"]), NOW + 260);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(served(&live), expect(&["192.0.2.54"], None));
    assert_eq!(booked(&manager), None);
    let records = "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. (1 3600 600 604800 300)\n\
                   @ IN NS ns.copy.test.\nns IN A 192.0.2.7\n";
    generation(
        &manager,
        "primary",
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: toml(),
                content: String::from("name = \"copy.test\"\nkind = \"primary\"\n"),
            },
            Payload::CreateFile {
                path: std::path::PathBuf::from("zones/copy-test/records.zone"),
                content: String::from(records),
            },
        ]),
        NOW + 270,
    );
    assert_eq!(served(&live), Some(None));
}
