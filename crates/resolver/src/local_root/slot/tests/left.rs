//! The failure of a copy that left force: the copy in force stays, the slot keeps each failed copy
//! that a walk still holds once, and a copy installed again withdraws again.

use std::sync::Arc;

use super::{NOW, at, far, generation, in_force, index};
use crate::local_root::slot::{LocalRoot, Met, Origin, Unused, Withdrawn};

/// The withdraw of a failure at [`NOW`].
fn reason() -> Withdrawn {
    Withdrawn::new(at(NOW), "com. DS failed validation: signature")
}

/// After the first failure of A, which B replaced, B stays in force, the read names no withdraw,
/// and the book can put the records of B in force again. Break: a `Left` handled as a withdraw of
/// the copy in force.
#[test]
fn a_failure_of_a_copy_that_left_force_keeps_the_copy_in_force() {
    let slot = LocalRoot::new();
    let a = index(10, 1);
    slot.install(Arc::clone(&a), far(), generation(1), Origin::Load)
        .unwrap();
    slot.install(index(11, 2), far(), generation(2), Origin::Load)
        .unwrap();
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Left);
    assert_eq!(in_force(&slot), Ok((11, generation(2))));
    assert_eq!(slot.report(at(NOW), None).withdrawn, None);
    slot.install(index(11, 2), far(), generation(3), Origin::Book)
        .expect("no copy is marked withdrawn");
    assert_eq!(in_force(&slot), Ok((11, generation(3))));
}

/// A copy that failed and is installed again, as the same index, withdraws again and moves the
/// watch once more. Its next failure moves nothing. Break: the arm of a copy met before ahead of
/// the arm of the copy in force, so the copy installed again stays in force after its failure.
#[test]
fn a_copy_installed_again_withdraws_again() {
    let slot = LocalRoot::new();
    let mut withdraws = slot.withdraws();
    let a = index(10, 1);
    slot.install(Arc::clone(&a), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::InForce);
    assert_eq!(*withdraws.borrow_and_update(), 1);
    slot.install(Arc::clone(&a), far(), generation(2), Origin::Load)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((10, generation(2))));
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::InForce);
    assert_eq!(in_force(&slot), Err(Unused::Withdrawn));
    assert!(withdraws.has_changed().unwrap());
    assert_eq!(*withdraws.borrow_and_update(), 2);
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Judged);
    assert!(!withdraws.has_changed().unwrap());
    assert_eq!(slot.book.lock().unwrap().failed.len(), 1, "A once");
}

/// A failed copy that no walk holds any more leaves the list at the next failure, so the list
/// holds the copies that walks hold, each once. Break: no drop of the entries that no walk holds.
#[test]
fn a_failed_copy_that_no_walk_holds_leaves_the_list() {
    let slot = LocalRoot::new();
    let a = index(10, 1);
    slot.install(Arc::clone(&a), far(), generation(1), Origin::Load)
        .unwrap();
    slot.install(index(11, 2), far(), generation(2), Origin::Load)
        .unwrap();
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Left);
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Judged);
    assert_eq!(slot.book.lock().unwrap().failed.len(), 1);
    drop(a);
    let d = index(12, 3);
    assert_eq!(slot.withdraw_judged(&d, reason()), Met::Left);
    let book = slot.book.lock().unwrap();
    assert_eq!(book.failed.len(), 1, "D alone");
    assert!(std::ptr::eq(book.failed[0].as_ptr(), Arc::as_ptr(&d)));
}

/// Copy C replaced B, which had replaced A, and failures of A, B and A come in that order while C
/// serves. A and B each move the watch once as `Left`, the second failure of A is `Judged`, and C
/// stays in force. Break: the list cleared at each new `Left`, so the second failure of A moves
/// the watch again.
#[test]
fn failures_of_two_replaced_copies_move_the_watch_once_each() {
    let slot = LocalRoot::new();
    let mut withdraws = slot.withdraws();
    let a = index(10, 1);
    slot.install(Arc::clone(&a), far(), generation(1), Origin::Load)
        .unwrap();
    let b = index(11, 2);
    slot.install(Arc::clone(&b), far(), generation(2), Origin::Load)
        .unwrap();
    slot.install(index(12, 3), far(), generation(3), Origin::Load)
        .unwrap();
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Left);
    assert_eq!(slot.withdraw_judged(&b, reason()), Met::Left);
    assert_eq!(slot.withdraw_judged(&a, reason()), Met::Judged);
    assert_eq!(*withdraws.borrow_and_update(), 2);
    assert_eq!(in_force(&slot), Ok((12, generation(3))));
}
