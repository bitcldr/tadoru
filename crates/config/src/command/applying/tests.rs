//! The books of two managers: a turn writes the books of the gate that gave it, and no other.

use crate::command::ConfigManager;
use crate::command::tests::manager;

/// Whether the book of the zones of `manager` holds zone `zone` stopped for a difference of its
/// journal, read through a turn of that manager.
fn differs(manager: &ConfigManager, zone: &zone::ZoneId) -> bool {
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .differing
            .lock()
            .unwrap()
            .contains_key(zone)
    })
}

/// The turn of one manager changes its own books, and not those of another: a stop of a zone for a
/// difference of its journal, made through the hold of one manager, stands in the book of that
/// manager alone. The same the other way, so a check that reads one book alone fails. Break: both
/// managers over one book that they share.
#[test]
fn the_turn_of_one_manager_writes_its_own_books_alone() {
    let (_first_dir, first) = manager();
    let (_second_dir, second) = manager();
    let zone = zone::ZoneId::new("example-test").unwrap();
    for (writer, other) in [(&first, &second), (&second, &first)] {
        assert!(!differs(writer, &zone) && !differs(other, &zone));
        {
            let applying = writer.hold_applying().unwrap();
            applying
                .locked()
                .stop_for_difference(&zone, "a test stops the zone");
        }
        assert!(
            differs(writer, &zone),
            "the book of the writer holds the stop"
        );
        assert!(
            !differs(other, &zone),
            "the book of the other holds no stop"
        );
        writer.locked_for_tests(|locked| {
            locked.zone_book().differing.lock().unwrap().clear();
            locked.zone_book().stopped.lock().unwrap().clear();
        });
    }
}
