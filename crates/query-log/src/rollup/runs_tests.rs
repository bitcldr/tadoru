//! The weight of a row of a sampled log, and the run frames that the writer of a segment needs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::hour_tests::{DAY, row};
use super::runs::Runs;
use crate::OneIn;
use crate::frame::{Row, Run};

#[test]
fn a_segment_starts_at_one_in_one_and_a_run_changes_the_weight() {
    let mut runs = Runs::new();
    let question = row(1, DAY, Some("a.example"), 1);
    assert_eq!(runs.weight(&question), 1);
    runs.apply(&Run {
        first_id: 5,
        one_in: OneIn::of(10),
    });
    assert_eq!(runs.weight(&question), 10);
    // A transfer weighs 1 in any run, so a zone that a secondary copies counts once.
    for qtype in [251, 252] {
        let transfer = Row {
            qtype,
            ..question.clone()
        };
        assert_eq!(runs.weight(&transfer), 1);
    }
}

#[test]
fn a_run_frame_comes_only_where_the_n_changes() {
    let mut runs = Runs::new();
    // A row kept as one in 1 at the start of a segment needs no run frame.
    assert_eq!(runs.change(Some(OneIn::EVERY), 1), None);
    assert_eq!(
        runs.change(Some(OneIn::of(4)), 2),
        Some(Run {
            first_id: 2,
            one_in: OneIn::of(4)
        })
    );
    assert_eq!(runs.change(Some(OneIn::of(4)), 3), None);
    // A transfer and an update hold no N: they neither start a run nor end one.
    assert_eq!(runs.change(None, 4), None);
    assert_eq!(runs.one_in(), OneIn::of(4));
    assert_eq!(
        runs.change(Some(OneIn::EVERY), 5),
        Some(Run {
            first_id: 5,
            one_in: OneIn::EVERY
        })
    );
    // A reader that applies each run frame weighs each row as the writer kept it.
    let mut read = Runs::new();
    read.apply(&Run {
        first_id: 2,
        one_in: OneIn::of(4),
    });
    assert_eq!(read.one_in(), OneIn::of(4));
}
