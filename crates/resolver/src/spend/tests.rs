use super::*;
use crate::chase::{Chase, Share, Speaker};
use crate::signature::{CryptoBudget, CryptoLimits};
use dns_proto::{Class, Message, Name, Opcode, Question, RecordType};
use tadoru_core::CryptoLimit;

/// The budget of a question whose deadline is now. No rule of the share reads the deadline.
fn spend() -> Spend {
    Spend::until(tokio::time::Instant::now())
}

/// A crypto budget of 100 hashes, with `spent` of them gone. The default holds 2,400, so a budget
/// that comes back with a bound of 100 is this one.
fn hashed(spent: u32) -> CryptoBudget {
    let mut budget = CryptoBudget::new(CryptoLimits {
        hashes: 100,
        ..CryptoLimits::default()
    });
    budget.hash(spent).unwrap();
    budget
}

/// A chase that judges nothing, which carries the share as each chase does.
fn chase() -> Chase {
    let question = Question {
        name: Name::root(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    Chase::aliases(
        &Message::query(7, Opcode::QUERY, question),
        Speaker::Resolver,
    )
}

/// `share` allows no chain question and no crypto call.
fn assert_spent(share: &Share, when: &str) {
    assert_eq!(share.asked, 24, "{when}");
    assert_eq!(
        share.budget.stopped(),
        Some(CryptoLimit::Calls),
        "{when}: a call is still allowed"
    );
}

/// `share` is the whole budget of a question.
fn assert_whole(share: &Share) {
    assert_eq!(share.asked, 0);
    assert!(share.budget.is_untouched());
}

/// The share goes out once. A second chase at the same moment gets nothing. Break: leave the share
/// in the slot, and the second chase gets a whole budget too.
#[test]
fn the_share_goes_out_once() {
    let spend = spend();
    assert_whole(&spend.take());
    assert_spent(&spend.take(), "a second take");
}

/// A share that comes back goes out again with the counts it came back with. Break: drop the write
/// of `give_share`, and the next take gets nothing.
#[test]
fn a_share_that_comes_back_goes_out_again() {
    let spend = spend();
    let mut share = spend.take();
    share.asked = 5;
    share.budget = hashed(30);
    spend.give_share(share);

    let again = spend.take();
    assert_eq!(again.asked, 5);
    assert_eq!(again.budget.hashes(), 30);
    assert_eq!(again.budget.limits().hashes, 100);
}

/// A chase gives back the questions and the crypto budget that it did not spend. Break: give a
/// fresh budget or a count of zero in place of what the chase carries.
#[test]
fn a_chase_gives_back_what_it_left() {
    let spend = spend();
    drop(spend.take());
    spend.give_back(Some(chase().with_asked(7).with_budget(hashed(60))));

    let left = spend.take();
    assert_eq!(left.asked, 7);
    assert_eq!(left.budget.hashes(), 60);
    assert_eq!(left.budget.limits().hashes, 100);
    assert_eq!(left.budget.stopped(), None);
}

/// A chase that was lost at its deadline leaves nothing for the next half. Break: give a fresh
/// share back for `None`.
#[test]
fn a_lost_chase_leaves_nothing() {
    let spend = spend();
    drop(spend.take());
    spend.give_back(None);
    assert!(spend.reduced());
    assert_spent(&spend.take(), "after a lost chase");
}

/// A cancel can drop a chase that holds the share. The share is then gone, so the question reads as
/// reduced and the next half gets nothing. The share that comes back untouched is the control: it
/// is not reduced. Break: read an empty slot as not reduced, or refill it at the next take.
#[test]
fn a_share_dropped_by_its_holder_is_gone() {
    let spend = spend();
    assert!(!spend.reduced(), "nothing was spent yet");
    let share = spend.take();
    assert!(spend.reduced(), "a chase holds the share");
    spend.give_share(share);
    assert!(!spend.reduced(), "the share came back whole");

    drop(spend.take());
    assert!(spend.reduced());
    assert_spent(&spend.take(), "after the drop");
}

/// Each part of a share alone makes it reduced. Break: read one of the two parts only.
#[test]
fn a_question_or_a_hash_alone_reduces_the_share() {
    for (asked, budget) in [(1, CryptoBudget::default()), (0, hashed(1))] {
        let spend = spend();
        drop(spend.take());
        spend.give_share(Share { asked, budget });
        assert!(spend.reduced(), "{asked} questions asked");
    }
}

/// The first half stays the first until the chase follows its alias, whatever it spends. Break:
/// set the mark in `take`, or answer `true` before `follow`.
#[test]
fn a_half_is_a_later_one_only_once_the_chase_follows() {
    let spend = spend();
    assert!(!spend.later());
    drop(spend.take());
    assert!(!spend.later(), "a take is not a step of the chain");
    spend.follow();
    assert!(spend.later());
    spend.follow();
    assert!(spend.later(), "a third half is a later one too");
}

/// The halves of one question share the state of its size: a loss in one turns the offer of the
/// other. A question with no `Spend` has a state of its own. Break: start from a fresh offer where
/// there is a `Spend`.
#[test]
fn the_halves_of_a_question_share_its_offer() {
    let spend = spend();
    let (first, second) = (offer_of(Some(&spend), true), offer_of(Some(&spend), false));
    let alone = offer_of(None, true);
    assert_eq!(second.size_for(4096), 4096);

    assert!(first.lost(4096));
    assert_eq!(second.size_for(4096), 1232);
    assert_eq!(offer_of(Some(&spend), true).size_for(4096), 1232);
    assert_eq!(alone.size_for(4096), 4096);
    assert_eq!(offer_of(None, true).size_for(4096), 4096);
}

/// The offer says whether somebody waits, with a `Spend` and without one, and one half that nobody
/// waits on does not change the next. Break: swap the arms, or read `waited` only where there is
/// no `Spend`.
#[test]
fn the_offer_says_whether_somebody_waits() {
    let spend = spend();
    for spend in [None, Some(&spend)] {
        assert!(!offer_of(spend, false).waited_on());
        assert!(offer_of(spend, true).waited_on());
    }
}
