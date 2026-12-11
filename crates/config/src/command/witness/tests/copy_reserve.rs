//! The load of the copy of a secondary counts the records that the set leaves free for the copy
//! of the local root.

use super::copies::*;
use super::*;
use crate::command::copies::LoadRefused;

/// A copy of a secondary whose set passes the bound with the copy of the root is refused for its
/// set, with the words of the copy of the root, and the zone, the files and the row stay. The
/// control: with the cell at 0, the same copy loads. Break: the set of a load is built from the
/// published zones with a cell of its own.
#[test]
fn a_load_of_a_secondary_past_the_combined_budget_is_refused() {
    let (_dir, manager, live) = secondary();
    let before = standing(&manager, &live);
    live.record_reserve().set(zone::MAX_SET_RECORDS);
    let refused = load(&manager, copy_of(5, ""), NOW + 200);
    assert!(
        matches!(
            &refused,
            Err(LoadRefused::Set(
                zone::ZoneError::TooManySetRecordsWithRoot { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), before);
    live.record_reserve().set(0);
    load(&manager, copy_of(5, ""), NOW + 300).unwrap();
}
