//! What a crate above `resolver` names of it by its root. `pipeline` lends the budget of a question
//! to each chase of its aliases, so `Spend` and `offer_of` stay public at the root of the crate.

use std::time::Duration;

use resolver::{Share, Spend, offer_of};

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
