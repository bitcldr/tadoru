//! The lines of the lists that start empty, for a set that holds a secondary with no copy. Its SOA
//! is a stand-in at serial 0 that it never served, so no line names it.

use zone::Emptied;

use super::*;
use crate::command::witness::lists::EmptiedLists;

/// A manager that keeps the lists and takes secondaries, serving `example.test`, padded, at serial
/// 2, beside the secondary `copy.test`, which holds no copy.
fn beside_a_secondary() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = manager_with(DifferenceLists::Kept);
    let manager = manager.with_secondaries();
    let meta = policy("example.test", "");
    let records = padded("example.test", 2);
    generation(
        &manager,
        "add-example",
        zone_files("example", &meta, &records),
        100,
    );
    generation(
        &manager,
        "add-copy",
        Payload::CreateFile {
            path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
            content: String::from(
                "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        110,
    );
    (dir, manager, live)
}

/// The lists that start empty pass a zone with no copy over, where a publish names it all the
/// same, and keep the zone beside it with its own serial: the line and the count of a list are
/// for a zone that serves its own SOA. A publish names such a zone only where the first rule of
/// `Zones::with_published` fails, since that rule names no zone that does not serve, so this
/// names it by hand. Break: the serial of each list read from `Zone::soa`, which gives the line
/// of the stand-in serial 0.
#[test]
fn the_lists_that_start_empty_name_no_zone_with_no_copy() {
    let (_dir, manager, live) = beside_a_secondary();
    let copy = ZoneId::new("copy-test").unwrap();
    let zones = live.load().zones.clone();
    let held = zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == &copy)
        .unwrap();
    assert_eq!(held.held_soa(), None, "the secondary holds no copy");
    let lines = EmptiedLists::of(
        &zones,
        vec![
            (copy.clone(), Emptied::ServedNothing),
            (example(), Emptied::Start),
        ],
        Vec::new(),
    );
    assert_eq!(
        lines.lists,
        [(
            example(),
            Name::from_text("example.test").unwrap(),
            Serial::new(2),
            Emptied::Start,
        )]
    );
    let logs = logged_debug(|| manager.locked_for_tests(|locked| lines.log(locked)));
    assert_eq!(emptied(&logs, "copy-test"), Vec::<String>::new(), "{logs}");
    assert_eq!(emptied(&logs, "example-test"), ["start"], "{logs}");
}
