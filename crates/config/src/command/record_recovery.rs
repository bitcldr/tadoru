//! The recovery of the changes of records at a start (ADR-095 Decision 6, "The recovery at a
//! start", as ADR-170 amends it; tasks 8a and 8b of `09-authoritative-zones/07-zone-types.md`).
//!
//! The start checks every settled row that names a place against the journal of its zone, before
//! it repairs any command, and decides every pending row from the same reading: `failed`,
//! `unknown`, pending, a candidate or a torn frame for the replay, or a stop of the zone.

mod after;
mod check;
mod decide;
mod pending;
mod reading;
mod rows;
mod settle;
mod start;
mod stops;
mod version;
mod way_out;

pub(in crate::command) use after::Recovering;
pub(in crate::command) use reading::stop_reason;
pub(in crate::command) use rows::RecordsRecovered;
#[cfg(test)]
pub(in crate::command) use start::FAIL_FINISH;
pub(in crate::command) use stops::StartStops;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod fixture;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
