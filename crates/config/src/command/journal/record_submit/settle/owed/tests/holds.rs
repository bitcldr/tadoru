//! The tests of a try that meets what a hold left.

use super::*;
use tadoru_core::UnixSeconds;

/// A refused append whose head a hold made `Unsettled` before the try gets its head back
/// before the append, so the next change of records of the zone is not refused for it.
#[test]
fn a_try_puts_back_the_head_of_a_refusal_that_a_hold_left() {
    let (row, _) = owing(Kind::Refused);
    row.manager.hold_owed_heads();
    assert_eq!(
        row.manager.head(&row.id),
        Some(Head::Unsettled {
            known: row.before.place()
        })
    );
    assert_eq!(try_at(&row, 130), Tried::Settled);
    assert_eq!(row.manager.head(&row.id), Some(row.before.head()));
    let next = super::super::super::super::tests::submission("example-test", "k2", None, "op");
    let answered = row.manager.zones().submit_record_change(
        &next,
        &|| UnixSeconds::new(140),
        &|| true,
        &|| UnixSeconds::new(140),
    );
    let stored = row
        .manager
        .control
        .stored_record_change(&next.key(), UnixSeconds::new(2000))
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            stored.result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied { .. },
                ..
            }
        ),
        "{answered:?}: {stored:?}"
    );
}
