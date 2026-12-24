//! What a crate above `resolver` names of it by its root. `pipeline` lends the budget of a question
//! to each chase of its aliases, so `Spend` and `offer_of` stay public at the root of the crate.
//! It also asks which failed candidate of a race answers, so `RaceFailure` and `fallback` do too.

use std::time::Duration;

use resolver::{RaceFailure, Share, Spend, fallback, offer_of};

/// A crate outside takes the share, gives it back and reads the deadline. Break: make `Spend`,
/// `offer_of`, a method that this test calls or the field private, and this file does not build.
#[test]
fn a_crate_above_lends_the_budget_of_a_question() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let spend = Spend::until(deadline);
    assert_eq!(spend.deadline, deadline);

    let share: Share = spend.take();
    assert!(spend.reduced(), "the share is out");
    spend.give_share(share);
    assert!(!spend.reduced(), "the share came back whole");

    spend.follow();
    assert!(spend.later());
    spend.give_back(None);
    assert_eq!(spend.take().asked, Spend::spent().asked);

    assert!(offer_of(Some(&spend), true).lost(4096));
    assert!(
        offer_of(Some(&spend), true).smaller(),
        "the offer is the one of the budget"
    );
}

/// A crate outside ranks failures whose cause is a type of its own, which has no trait at all. The
/// rank reads no cause: two of them tie, and the earlier answers. Break: make `RaceFailure` or
/// `fallback` private, or ask a trait of the cause, and this file does not build. Take the later of
/// a tie, or rank a failure code, and the test fails.
#[test]
fn a_crate_above_ranks_failures_with_a_cause_of_its_own() {
    struct Cause;

    let failed = [
        RaceFailure::Code,
        RaceFailure::Refused,
        RaceFailure::Unjudged(Cause),
        RaceFailure::Unjudged(Cause),
    ];
    assert_eq!(fallback(&failed), Some(2));
    assert_eq!(fallback(&[RaceFailure::<Cause>::Code]), None);
}
