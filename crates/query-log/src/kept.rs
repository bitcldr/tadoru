//! What the rows behind the figures of an hour or of a range were kept as: every question as a
//! row, one question in N, more than one N, or no row at all beside the counts.
//!
//! The lists, the devices and the percentiles of an hour rest on its rows, and the rows of a log
//! that keeps one question in N stand for N questions each. The counts of an hour count every
//! question, so they need no such mark. The fold writes the state of each hour into its bucket,
//! because the buckets and the lists outlive the rows and the runs of N that say it.
//!
//! The N of a row comes from the runs of `sample_runs`. A transfer weighs 1 whatever the N, and an
//! update is not a question, so neither says anything of the N.

use super::OneIn;

/// The most that `keep_one_row_in` takes. An N past it, in a bucket or a run, comes only from an
/// edited or a foreign file, and reads as mixed.
const LARGEST_N: i64 = 1000;

/// What the rows behind a figure were kept as: the figures of the lists, the devices and the
/// percentiles of an hour, or of a range of hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Every question is a row: nothing is estimated.
    All,
    /// Every row that the figures rest on was kept as one question in this N, from 2 to 1000, and
    /// weighs N.
    OneIn(OneIn),
    /// The rows were kept under more than one N, or beside questions skipped under an N that no
    /// row shows, or in an hour that a build before the mark folded while it sampled.
    Mixed,
    /// No row holds an N, and the counts hold the questions: no list names them.
    CountsAlone,
}

/// The state of one hour, as its bucket stores it: [`Kept`], and `Neutral` for an hour with no
/// question row that can hold an N and no count, such as an hour of transfers alone. Such an hour
/// says nothing of the N of a range. On its own it reads [`Kept::All`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum HourKept {
    /// No question row that can hold an N, and no count. Also the state of an hour with no question
    /// at all, whose bucket is the default.
    #[default]
    Neutral,
    Kept(Kept),
}

impl HourKept {
    /// The state of an hour from the N of its question rows that can hold one, `low` and `high`
    /// the smallest and the largest, or `None` where it has none, and whether it holds counts.
    ///
    /// Rows at 1 beside counts are mixed: a count is a question skipped under an N above 1, and no
    /// row of the hour shows that N. That is an hour in which the log went from 1 to N and whose
    /// first row at N came after its end.
    pub(crate) fn of_hour(rows: Option<(i64, i64)>, counts: bool) -> Self {
        let Some((low, high)) = rows else {
            return match counts {
                true => Self::Kept(Kept::CountsAlone),
                false => Self::Neutral,
            };
        };
        if low != high || !(1..=LARGEST_N).contains(&low) {
            return Self::Kept(Kept::Mixed);
        }
        match (low, counts) {
            (1, true) => Self::Kept(Kept::Mixed),
            (1, false) => Self::Kept(Kept::All),
            (n, _) => Self::Kept(one_in(n)),
        }
    }

    /// The state that a bucket stores: 1 every question a row, 2 to 1000 its N, 0 counts alone, -1
    /// mixed, -2 neutral.
    pub(crate) fn stored(self) -> i64 {
        match self {
            Self::Neutral => -2,
            Self::Kept(Kept::All) => 1,
            Self::Kept(Kept::OneIn(n)) => i64::from(n.get()),
            Self::Kept(Kept::Mixed) => -1,
            Self::Kept(Kept::CountsAlone) => 0,
        }
    }

    /// The state of a stored value. Every value that [`HourKept::stored`] does not give, such as
    /// 5000 or -3 of an edited file, is mixed, never a state that says more.
    pub(crate) fn of_stored(value: i64) -> Self {
        match value {
            -2 => Self::Neutral,
            0 => Self::Kept(Kept::CountsAlone),
            1 => Self::Kept(Kept::All),
            2..=LARGEST_N => Self::Kept(one_in(value)),
            _ => Self::Kept(Kept::Mixed),
        }
    }

    /// The state of a bucket that a build before the mark folded, `stored` NULL: every question a
    /// row where the hour was never sampled, else mixed, as the file no longer says its N.
    pub(crate) fn of_bucket(stored: Option<i64>, sampled: bool) -> Self {
        match (stored, sampled) {
            (Some(value), _) => Self::of_stored(value),
            (None, false) => Self::Kept(Kept::All),
            (None, true) => Self::Kept(Kept::Mixed),
        }
    }

    /// The state of the hour on its own: an hour of transfers alone holds every question as a row.
    pub(crate) const fn alone(self) -> Kept {
        match self {
            Self::Neutral => Kept::All,
            Self::Kept(kept) => kept,
        }
    }
}

/// An N from 2 to 1000 as a [`Kept::OneIn`]. The callers hold the bounds.
fn one_in(n: i64) -> Kept {
    Kept::OneIn(OneIn::of(u32::try_from(n).unwrap_or(u32::MAX)))
}

/// The state of a range of hours, from the state of each, as the rows of one hour combine: the
/// set of the N of the hours whose rows hold one, and whether any hour holds counts alone.
///
/// A mixed hour, or two N, make the range mixed. A set of 1 beside counts is mixed, as in one
/// hour. One N above 1 is that N, whatever the counts. No N gives counts alone where an hour holds
/// counts, and every question a row where none does, which a range with no hour reads too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RangeKept {
    /// The smallest and the largest N of the hours whose rows hold one.
    n: Option<(u32, u32)>,
    counts: bool,
    mixed: bool,
}

impl RangeKept {
    pub(crate) fn add(&mut self, hour: HourKept) {
        let n = match hour {
            HourKept::Neutral => return,
            HourKept::Kept(Kept::Mixed) => {
                self.mixed = true;
                return;
            }
            HourKept::Kept(Kept::CountsAlone) => {
                self.counts = true;
                return;
            }
            HourKept::Kept(Kept::All) => 1,
            HourKept::Kept(Kept::OneIn(n)) => n.get(),
        };
        self.n = Some(match self.n {
            None => (n, n),
            Some((low, high)) => (low.min(n), high.max(n)),
        });
    }

    pub(crate) fn kept(self) -> Kept {
        if self.mixed {
            return Kept::Mixed;
        }
        match (self.n, self.counts) {
            (Some((low, high)), _) if low != high => Kept::Mixed,
            (Some((1, _)), true) => Kept::Mixed,
            (Some((1, _)), false) => Kept::All,
            (Some((n, _)), _) => Kept::OneIn(OneIn::of(n)),
            (None, true) => Kept::CountsAlone,
            (None, false) => Kept::All,
        }
    }
}
