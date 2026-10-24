//! The decision of the pending rows of a zone at a start (ADR-095 Decision 6 step 1, as ADR-170
//! amends it; plan 3 of tasks 8a and 8b, section 4 B): each settles `failed` or `unknown`, stays
//! pending, waits for the replay of the start, or stops its zone.

use state::PlacedRecordChange;

use super::super::remake::hex;
use super::super::{ConfigManager, Until};
use super::decide::{Decision, decide, not_in_journal, unknown};
use super::reading::{Reading, stop_reason};
use super::rows::RecordsRecovered;
use super::settle::StartSettled;

impl ConfigManager {
    /// The decision of the pending rows `rows` of zone `id` from `reading`, at `now`. One row is
    /// decided alone. Two or more decide neither: one entry of the barrier holds one result, so a
    /// settlement of one would free the zone while the other waits. They wait for a later build.
    pub(super) fn decide_pending(
        &self,
        now: i64,
        id: &zone::ZoneId,
        rows: &[&PlacedRecordChange],
        reading: &Reading,
        recovered: &mut RecordsRecovered,
    ) {
        match rows {
            [] => {}
            [row] => self.decide_at_start(now, id, row, reading, recovered),
            _ => {
                for row in rows {
                    self.hold_at_start(Some(id.clone()), row.command(), Until::LaterBuild);
                    recovered.held.push(row.command().clone());
                }
            }
        }
    }

    /// What the journal of the zone, as `reading` holds it, decides of the pending row `row`.
    pub(super) fn decision_of(&self, row: &PlacedRecordChange, reading: &Reading) -> Decision {
        let holder_of = |place| {
            self.control
                .holder_of(place)
                .map_err(|error| error.to_string())
        };
        decide(
            row.command(),
            row.place(),
            row.holder(),
            reading,
            &holder_of,
        )
    }

    /// The decision of the pending row `row` of zone `id` from `reading`, at `now`.
    fn decide_at_start(
        &self,
        now: i64,
        id: &zone::ZoneId,
        row: &PlacedRecordChange,
        reading: &Reading,
        recovered: &mut RecordsRecovered,
    ) {
        let decision = self.decision_of(row, reading);
        self.settle_decided(now, id, row, decision, recovered);
    }

    /// Do what `decision` says of the pending row `row` of zone `id`, at `now`: `failed` and
    /// `unknown` settle here. A row that stays pending holds the zone, until a later build where
    /// the running revision does not read its journal, and else until the next start. A candidate
    /// and a torn frame wait for a later build, whose replay settles them. A stop stops the zone,
    /// and holds it.
    fn settle_decided(
        &self,
        now: i64,
        id: &zone::ZoneId,
        row: &PlacedRecordChange,
        decision: Decision,
        recovered: &mut RecordsRecovered,
    ) {
        let command = row.command();
        let hold = |recovered: &mut RecordsRecovered, until: Until| {
            self.hold_at_start(Some(id.clone()), command, until);
            recovered.held.push(command.clone());
        };
        let settlement = match decision {
            Decision::NotRead => {
                tracing::warn!(%command, zone = %id, "the running revision does not read the journal of a pending change of records, so it waits for a later build (ADR-170)");
                return hold(recovered, Until::LaterBuild);
            }
            Decision::Pending(why) => {
                tracing::warn!(%command, zone = %id, %why, "the start leaves a change of records pending");
                return hold(recovered, Until::NextStart);
            }
            Decision::Candidate { current, checksum } => {
                tracing::warn!(%command, zone = %id, journal = hex(&current), checksum = hex(&checksum), "the journal holds the frame of a pending change of records, which a later build settles");
                return hold(recovered, Until::LaterBuild);
            }
            Decision::Torn => {
                tracing::warn!(%command, zone = %id, "a torn frame is at the place of a pending change of records, which a later build settles");
                return hold(recovered, Until::LaterBuild);
            }
            Decision::Stop(reason) => {
                self.stop_at_start(id, &reason);
                recovered.stopped.push((id.clone(), reason));
                return hold(recovered, Until::NextStart);
            }
            Decision::Failed(problem) => not_in_journal(command, problem),
            Decision::Unknown(problem) => unknown(command, problem),
        };
        let Some(settlement) = settlement else {
            tracing::error!(%command, zone = %id, "the answer of a change of records that the start settles does not build, so it stays pending");
            return hold(recovered, Until::NextStart);
        };
        match self.settle_at_start(&row.key(), command, &|_| settlement.clone(), now) {
            StartSettled::Done => {
                tracing::warn!(%command, zone = %id, "the start settled a change of records that the last run did not finish");
                recovered.settled.push(command.clone());
            }
            StartSettled::Owed => hold(recovered, Until::NextStart),
            StartSettled::Disagrees(what) => {
                let reason = stop_reason(command, &what);
                self.stop_at_start(id, &reason);
                recovered.stopped.push((id.clone(), reason));
                hold(recovered, Until::NextStart);
            }
        }
    }
}
