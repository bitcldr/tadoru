//! The scheduler of the expiry sweep: a task that sweeps each zone with `record_expiry` at the
//! expiry times of its records (task 21 of `11-console-parity/01-zone-editing.md`, "The wakes",
//! ADR-334 point 7, decision 535).
//!
//! The task wakes at the deadline of a zone, at the retry of a zone, at each tick or resume of the
//! zone clock, and at a publish of the zones. At each wake it reads the clock and the zones on the
//! blocking pool, and sweeps each zone that is due, one after the other, through
//! `ConfigManager::submit_record_expiry`, which reads the limit again under its locks. Its state is
//! in memory alone: a start reads the zones and the clock again.

mod schedule;
mod task;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub(crate) use task::{Sweeper, start};
