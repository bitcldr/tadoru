//! The decision of the pending rows of a zone at a start (ADR-095 Decision 6 step 1, as ADR-170
//! amends it; plan 3 of tasks 8a and 8b, section 4 B): each settles `failed` or `unknown`, stays
//! pending, waits for the replay of the start, or stops its zone.

use state::PlacedRecordChange;

use super::super::remake::hex;
use super::super::{ConfigManager, Owed, Until};
use super::after::{Recovering, Waits};
use super::decide::{Decision, decide, not_in_journal, unknown};
use super::reading::{Reading, stop_reason};
use super::rows::RecordsRecovered;
use super::settle::StartSettled;

impl ConfigManager {
    /// The decision of the pending rows `rows` of zone `id` from `reading`, at `now`. One row is
    /// decided alone. Two or more are no state of this build, because a zone owes one result at
    /// most: they settle only where every one of them settles `unknown`, as after a cut below the
    /// first place or a remake, and else the zone stops, with every command named (the
    /// maintainer's decision D2).
    pub(super) fn decide_pending(
        &self,
        now: i64,
        id: &zone::ZoneId,
        rows: &[&PlacedRecordChange],
        reading: &Reading,
        recovered: &mut RecordsRecovered,
    ) {
        let [row, ..] = rows else {
            return;
        };
        if rows.len() == 1 {
            return self.decide_at_start(now, id, row, reading, recovered);
        }
        let decisions: Vec<Decision> = rows
            .iter()
            .map(|row| self.decision_of(row, reading))
            .collect();
        if decisions
            .iter()
            .all(|decision| matches!(decision, Decision::Unknown(_)))
        {
            for (row, decision) in rows.iter().zip(decisions) {
                self.settle_decided(now, id, row, decision, recovered);
            }
            return;
        }
        let reason = two_pending(id, rows);
        self.stop_at_start(id, &reason);
        recovered.stopped.push((id.clone(), reason));
        for row in rows {
            self.hold_at_start(Some(id.clone()), row.command(), Until::NextStart);
            recovered.held.push(row.command().clone());
        }
    }

    /// The reason that the decision of the pending rows `rows` of zone `id` from `reading` stops
    /// the zone for, where it does, with no write ([`ConfigManager::decide_pending`]).
    pub(super) fn pending_stop(
        &self,
        id: &zone::ZoneId,
        rows: &[&PlacedRecordChange],
        reading: &Reading,
    ) -> Option<String> {
        match rows {
            [] => None,
            [row] => match self.decision_of(row, reading) {
                Decision::Stop(reason) => Some(reason),
                _ => None,
            },
            _ => (!rows
                .iter()
                .all(|row| matches!(self.decision_of(row, reading), Decision::Unknown(_))))
            .then(|| two_pending(id, rows)),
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
    /// and a torn frame wait for the replay of this start. A stop stops the zone, and holds it.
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
                tracing::warn!(%command, zone = %id, journal = hex(&current), "the journal holds the frame of a pending change of records, which the start settles after its replay");
                return self.wait_for_the_replay(row, id, Waits::Candidate { checksum }, recovered);
            }
            Decision::Torn => {
                tracing::warn!(%command, zone = %id, "a torn frame is at the place of a pending change of records, which the start settles after its replay");
                return self.wait_for_the_replay(row, id, Waits::Torn, recovered);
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

    /// Hold zone `id` as owing the pending row `row`, which waits for the replay of the start, as
    /// `waits` says (task 8b). A zone that owes a result already keeps it.
    fn wait_for_the_replay(
        &self,
        row: &PlacedRecordChange,
        id: &zone::ZoneId,
        waits: Waits,
        recovered: &mut RecordsRecovered,
    ) {
        let waiting = Recovering::new(
            row.key(),
            row.command().clone(),
            id.clone(),
            (row.revision(), row.place()),
            waits,
        );
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(Some(id.clone()))
            .or_insert_with(|| Owed::Recovering(Box::new(waiting)));
        recovered.held.push(row.command().clone());
    }
}

/// Why two or more pending rows `rows` of zone `id` stop it: a zone owes one result at most, so
/// this build does not make the state (the maintainer's decision D2). The reason names every
/// command, and the way out.
fn two_pending(id: &zone::ZoneId, rows: &[&PlacedRecordChange]) -> String {
    let commands: Vec<String> = rows.iter().map(|row| row.command().to_string()).collect();
    format!(
        "zone {id} has {} pending changes of records, {}, and a zone owes one result at most. \
         The zone answers SERVFAIL and takes no change until the server stops. A cut below the \
         first of their places or a remake of the journal, with the server stopped, settles them \
         at the next start",
        rows.len(),
        commands.join(" and ")
    )
}
