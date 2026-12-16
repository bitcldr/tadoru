//! The rollups of the segment log: the counts of each hour and the top lists of each hour and of
//! each UTC day.
//!
//! Every question that the log took is in a frame of the log: a row in a frame of rows, or a count
//! in a counts frame. The rollups count those frames, so the log itself is the input of every
//! count. An hour that closes writes its top lists into the log, and its seal into the month file
//! of the current UTC month, or of the month of its first try where the seal waited: the counters
//! of the hour, its devices and its percentiles, and the position in the log that it counted up
//! to.
//!
//! `hour` holds the counters of one hour with their bounds, `lists` the top lists and their merge
//! into the lists of a day, `runs` the weight of a row of a sampled log, and `month` the month
//! files. `count` holds the open hour, the next hour and the corrections, `close` the close of an
//! hour and the daily lists, `start` the start of the rollups, `frames` the reads of the log
//! that they need, and `redact` what a redaction asks of them. `room` holds the account of the
//! month files in memory mode.

mod bound;
mod close;
mod count;
mod fit;
mod frames;
mod gone;
mod hour;
mod lists;
mod month;
mod redact;
mod room;
mod runs;
mod start;

#[cfg(test)]
pub(crate) mod bench;
#[cfg(test)]
mod close_tests;
#[cfg(test)]
mod count_tests;
#[cfg(test)]
mod damage_tests;
#[cfg(test)]
mod delete_month_tests;
#[cfg(test)]
mod fields_tests;
#[cfg(test)]
pub(crate) mod frames_tests;
#[cfg(test)]
mod gone_start_tests;
#[cfg(test)]
mod gone_tests;
#[cfg(test)]
mod hole_clock_tests;
#[cfg(test)]
mod hole_tests;
#[cfg(test)]
mod hour_tests;
#[cfg(test)]
mod lists_tests;
#[cfg(test)]
mod mark_damage_tests;
#[cfg(test)]
mod month_tests;
#[cfg(test)]
mod property_tests;
#[cfg(test)]
mod prune_room_tests;
#[cfg(test)]
mod redact_tests;
#[cfg(test)]
mod retry_tests;
#[cfg(test)]
mod room_tests;
#[cfg(test)]
mod runs_tests;
#[cfg(test)]
mod seal_damage_tests;
#[cfg(test)]
mod start_bound_tests;
#[cfg(test)]
mod start_tests;

#[cfg(test)]
pub(crate) use bound::hooks as bound_hooks;
pub(crate) use bound::{Base, Latest, StartBound, latest_of, start_bound, with_gone};
#[cfg(any(test, feature = "bench-internals"))]
pub use close::HOURLY_KEPT;
#[cfg(feature = "bench-internals")]
pub use close::OWED_TRIES;
pub use close::{Closed, Left, Log, LogFault, Origin, Owing, Rollups, target_before};
pub use count::last_mark_day;
#[cfg(any(test, feature = "bench-internals"))]
pub use count::{Counting, MAX_CORRECTIONS, TRY_DAYS};
#[cfg(feature = "bench-internals")]
pub use count::{LATER_MARK_DAYS, Plan};
#[cfg(test)]
pub(crate) use fit::admission_need;
pub use fit::admits_alone;
pub use frames::Segment;
#[cfg(test)]
pub(crate) use frames::frames_read;
#[cfg(feature = "bench-internals")]
pub use frames::{Checked, frames_checked, frames_of, hourly_lists};
#[cfg(any(test, feature = "bench-internals"))]
pub use frames::{Scan, each_frame};
#[cfg(test)]
pub(crate) use gone::hooks as gone_hooks;
pub(crate) use gone::question_hours;
#[cfg(any(test, feature = "bench-internals"))]
pub use hour::{Bounds, Hour, TOP_KEYS};
#[cfg(feature = "bench-internals")]
pub use hour::{DEVICE_BYTES, MAX_DEVICES, MAX_TIMES, TOP_BYTES};
pub use hour::{Figures, OPEN_HOUR, add_counters};
#[cfg(any(test, feature = "bench-internals"))]
pub use lists::{DayHours, LIST_KEYS, daily_body, fit_daily};
#[cfg(feature = "bench-internals")]
pub use lists::{LIST_BYTES, daily, fit_hourly};
pub use lists::{OwnedList, OwnedLists};
pub use month::{
    DAMAGED_KEPT, FOLDER as MONTH_FOLDER, MonthError, Months, SealKey, month_of, month_path,
    months, parse_month,
};
#[cfg(feature = "bench-internals")]
pub use month::{DailyRead, MonthRead, corrections_len, mark_lost, repair, set_aside_unreadable};
#[cfg(any(test, feature = "bench-internals"))]
pub use month::{MonthFile, SealSummary, month_days, read_month};
#[cfg(any(test, feature = "bench-internals"))]
pub use redact::EARLY_SEALS_A_DAY;
pub use redact::{AloneRoom, Due, ListsOwed, Rewritten, rewrite_alone};
#[cfg(feature = "bench-internals")]
pub use redact::{NoShare, SealWaits};
pub(crate) use room::protected_taken;
pub use room::{Hold, MonthRoom};
pub use runs::Runs;
pub use start::{Found, StartError};

/// The milliseconds of an hour.
pub const HOUR_MS: i64 = 3_600_000;

/// The milliseconds of a UTC day.
pub const DAY_MS: i64 = 24 * HOUR_MS;

/// The bound of the rollups of one UTC day in the month files: 24 seals, the three daily lists, the
/// corrections in the seals that the day writes, its mark, and the early seals of redaction.
pub const DAY_ROLLUP_BYTES: usize = 256 << 10;

/// The share of [`DAY_ROLLUP_BYTES`] that the corrections in the seals of one day take.
pub const DAY_CORRECTION_BYTES: usize = 31 << 10;

/// The start of the hour of `at`, in milliseconds since the Unix epoch.
#[must_use]
pub const fn hour_of(at: i64) -> i64 {
    at.div_euclid(HOUR_MS).saturating_mul(HOUR_MS)
}

/// The start of the UTC day of `at`.
#[must_use]
pub const fn day_of(at: i64) -> i64 {
    at.div_euclid(DAY_MS).saturating_mul(DAY_MS)
}
