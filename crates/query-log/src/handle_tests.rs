//! The handle of the query path: which questions it keeps as rows, and what a count of a question
//! that it keeps no row of holds. Moved from the tests of the store of before onto the handle that
//! feeds the log of segments.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::Transport;

use crate::testing as t;
use crate::{OneIn, Privacy, QueryCount, QueryFacts, Source};

/// `keeps` over a fixed sequence of ten at one in 3 keeps the 1st, 4th, 7th and 10th, by hand
/// count, and two clones of one handle together keep exactly one in 3. At one in 1 it keeps every
/// one. Break: keep the question after each one in N, and the first is not kept.
#[test]
fn one_question_in_n_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let running = t::store_on_disk(dir.path(), Privacy::STORE_ALL);
    let log = running.log.clone();
    let three = OneIn::of(3);
    let kept: Vec<bool> = (0..10).map(|_| log.keeps(three)).collect();
    assert_eq!(
        kept,
        [
            true, false, false, true, false, false, true, false, false, true
        ]
    );
    let other = log.clone();
    let together: Vec<bool> = (0..6)
        .map(|at| match at % 2 {
            0 => log.keeps(three),
            _ => other.keeps(three),
        })
        .collect();
    // The shared count is at 10, so the 12th and the 15th questions are kept.
    assert_eq!(together, [false, false, true, false, false, true]);
    assert!((0..5).all(|_| log.keeps(OneIn::EVERY)));
    assert_eq!(OneIn::of(0), OneIn::EVERY);
}

/// A count made with `store_clients` off holds no transport, and one made with it on holds its
/// transport. The constructor is where the query path applies the switch. The other two cases of
/// the test of the store of before, a switch that goes off after the count is made, are not
/// covered here: a count made before the switch went off keeps its transport. Break: keep the
/// transport whatever the switch.
#[test]
fn a_count_with_clients_off_holds_no_transport() {
    let facts = QueryFacts {
        transport: Some(Transport::Https),
        ..t::facts(3_600_000, 1, 0, Source::Forwarded)
    };
    let off = Privacy {
        store_names: true,
        store_clients: false,
    };
    assert_eq!(QueryCount::new(&facts, off).transport, None);
    assert_eq!(
        QueryCount::new(&facts, Privacy::STORE_ALL).transport,
        Some(Transport::Https)
    );
}
