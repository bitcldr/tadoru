//! The weight of a row of a sampled log in the top lists of its hour.
//!
//! The query path keeps one question in N as a row, and counts the others. A row stands for the
//! N questions of its sample in the lists, and for one question in the counters. A run frame of a
//! segment says from which id on the rows were kept as one in N. Each segment starts at one in 1,
//! so the runs of a segment alone give the weight of each of its rows, wherever a read of it
//! starts. Only a question that the query path sampled holds an N: a transfer and an update hold
//! none, so they neither start a run nor end one. A transfer, of type AXFR or IXFR, weighs 1 in
//! any run, so a zone that a secondary copies counts once.

use crate::OneIn;
use crate::frame::{Row, Run};

/// The type codes of AXFR and IXFR.
const TRANSFERS: [u16; 2] = [252, 251];

/// The run of the rows of a segment, as its frames go by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runs {
    one_in: OneIn,
}

impl Default for Runs {
    fn default() -> Self {
        Self::new()
    }
}

impl Runs {
    /// The runs of a segment at its start: one in 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            one_in: OneIn::EVERY,
        }
    }

    /// The run of rows kept as one in `one_in`.
    #[must_use]
    pub const fn of(one_in: OneIn) -> Self {
        Self { one_in }
    }

    /// The N of the run of the rows from here on.
    #[must_use]
    pub const fn one_in(&self) -> OneIn {
        self.one_in
    }

    /// A run frame of the segment: the rows from it on were kept as one in its N.
    pub const fn apply(&mut self, run: &Run) {
        self.one_in = run.one_in;
    }

    /// The questions that `row` stands for in the top lists of its hour.
    #[must_use]
    pub fn weight(&self, row: &Row<'_>) -> u64 {
        match is_transfer(row.qtype) {
            true => 1,
            false => u64::from(self.one_in.get()),
        }
    }

    /// The run frame that a row of id `id`, kept as one in `one_in`, needs before it: where its N
    /// differs from the run of the rows before it. The run is then that of the row.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn change(&mut self, one_in: Option<OneIn>, id: u64) -> Option<Run> {
        let one_in = one_in.filter(|one_in| *one_in != self.one_in)?;
        self.one_in = one_in;
        Some(Run {
            first_id: id,
            one_in,
        })
    }
}

/// Whether a question of the type `qtype` is a transfer, which holds no N of a sample.
#[must_use]
pub fn is_transfer(qtype: u16) -> bool {
    TRANSFERS.contains(&qtype)
}
