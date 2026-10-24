//! The settlement of the changes of records that the recovery of a start leaves for its replay
//! (task 8b1a): a torn row of a zone that the start stops settles, and its zone keeps its head
//! held.

use super::pending::{crashed, row};

use super::{id, stop_of, two_zones};
use crate::command::record_submit::LandStep;
use crate::command::updates::Head;
use crate::command::updates::tests::restarted_with;

/// A torn row of a zone that the start stops after its recovery, as the reconcile of the start can
/// stop it, settles `failed` once the replay cuts its frame: the cut is synced. Its entry goes, and
/// the head of the zone stays `Unsettled`, because the zone stops (R8BA-005).
#[test]
fn a_torn_row_of_a_zone_that_the_start_stops_settles_and_keeps_its_head_held() {
    let (dir, manager, _live) = two_zones();
    let (key, _command) = crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    let path = crate::command::updates::tests::journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.stop_at_start(&id(), "a test stops it");
    });
    assert_eq!(stop_of(&live, &id()).as_deref(), Some("a test stops it"));
    assert!(
        replayed
            .torn
            .iter()
            .any(|(zone, _, last)| *zone == id() && *last == 1)
    );
    assert!(
        matches!(
            row(&manager, &key).result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Failed { .. },
                ..
            }
        ),
        "{:?}",
        row(&manager, &key).result()
    );
    assert!(!manager.owes_for_every_zone());
    assert!(
        matches!(manager.head(&id()), Some(Head::Unsettled { .. })),
        "{:?}",
        manager.head(&id())
    );
    assert!(
        !manager.owed.lock().unwrap().contains_key(&Some(id())),
        "the entry of the zone goes"
    );
}
