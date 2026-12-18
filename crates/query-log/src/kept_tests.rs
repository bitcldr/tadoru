//! What the rows behind the figures were kept as: the rule that gives the state of a range of
//! hours from the state of each.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::kept::{HourKept, RangeKept};
use super::*;

fn one_in(n: u32) -> Kept {
    Kept::OneIn(OneIn::of(n))
}

/// The rule of a range, case by case, on the states of its hours.
#[test]
fn the_rule_of_a_range() {
    let all = HourKept::Kept(Kept::All);
    let ten = HourKept::Kept(one_in(10));
    let twenty = HourKept::Kept(one_in(20));
    let mixed = HourKept::Kept(Kept::Mixed);
    let alone = HourKept::Kept(Kept::CountsAlone);
    let neutral = HourKept::Neutral;
    for (hours, expected) in [
        (vec![], Kept::All),
        (vec![neutral], Kept::All),
        (vec![all, all], Kept::All),
        (vec![all, neutral], Kept::All),
        (vec![ten, ten, neutral], one_in(10)),
        (vec![ten, alone], one_in(10)),
        (vec![alone, alone], Kept::CountsAlone),
        (vec![all, alone], Kept::Mixed),
        (vec![all, ten], Kept::Mixed),
        (vec![ten, twenty], Kept::Mixed),
        (vec![ten, mixed], Kept::Mixed),
        (vec![alone, mixed], Kept::Mixed),
    ] {
        let mut range = RangeKept::default();
        for hour in &hours {
            range.add(*hour);
        }
        assert_eq!(range.kept(), expected, "{hours:?}");
    }
}
