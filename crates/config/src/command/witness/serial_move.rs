//! `Payload::SerialMove`, the eighth writer of a journal (ADR-194, ADR-198,
//! `docs/12-zone-replication/01-serial-witness.md`, "How a serial moves", tasks 8c and 8d).
//!
//! A zone that the serve gate judged `MovePast` waits, stopped, for its move. The move runs as any
//! writer of a journal, under one hold of the lock of the applier: the owed result first, the stop
//! checks, the repair of a missing journal, the stop checks again, the candidate, and the judgment
//! again. A zone at its row, or ahead of it, serves with no move. Else the move writes
//! (`write.rs`): the plan, the row of the ledger, the first journal of a zone that has none, the
//! group, its append, the row of the witness, the publish, and the finish of the ledger. Only the
//! last step serves, and the zone stays stopped until then.

use std::sync::Arc;

use state::{WitnessRow, WitnessWrite};
use tadoru_core::CommandId;
use zone::{Judgment, Witnessed};

use super::super::record_submit::Barrier;
use super::super::updates::{Head, Writing};
use super::super::{ConfigManager, Owed};
use super::gate::{served_row, system_time, witnessed_of};
use super::{STOP_WAITS, WaitKind, apex_of};

mod write;

#[cfg(test)]
pub(in crate::command) use write::{CRASH, MoveCrash};

/// What one move of a serial came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The zone waits for no move: another path settled it.
    Nothing,
    /// The serial moved from `from` to `to` in `steps` transactions, and the zone serves.
    Moved { from: u32, to: u32, steps: usize },
    /// The judgment under the lock found the zone at its row or ahead of it, and the zone serves
    /// with no move.
    Lifted,
    /// The move waits, and the zone stays stopped: for an owed result, a freeze, or a zone turned
    /// off.
    Waits(String),
    /// The zone stopped for another reason, which holds it until the process ends.
    Stopped(String),
    /// A check refused the move before any write of its source, and the zone stays stopped until
    /// a change of the configuration, which moves it again (R-W8-004).
    Refused(String),
    /// A write whose outcome is not clear failed, and the zone stays stopped until a restart.
    Failed(String),
}

/// The words that the reason of a wait for an owed result adds to the reason of its move.
const OWED: &str = ", and it waits for the result of a change of records: ";

impl ConfigManager {
    /// Run each move that waits, one zone after the other, each under its own hold of the lock of
    /// the applier, at `now`. The start runs it right after its replay, and the binary at each
    /// tick of the checkpoints, never from inside the lock (Q6 of the plan pass). It gives the
    /// outcome of each. A wait of another kind than `Move` takes no work here.
    pub fn run_serial_moves(&self, now: i64) -> Vec<(zone::ZoneId, MoveOutcome)> {
        let queued: Vec<zone::ZoneId> = self
            .witness_lock()
            .as_ref()
            .map(|held| {
                held.waits
                    .iter()
                    .filter(|(_, wait)| wait.kind == WaitKind::Move)
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        queued
            .into_iter()
            .map(|id| {
                let outcome = self.submit_serial_move(&id, now);
                (id, outcome)
            })
            .collect()
    }

    /// Move the serial of zone `id` past the serial that its apex served, where the zone waits
    /// for that move, at `now`.
    pub fn submit_serial_move(&self, id: &zone::ZoneId, now: i64) -> MoveOutcome {
        let applying = match self.hold_applying() {
            Ok(applying) => applying,
            Err(closed) => {
                return MoveOutcome::Failed(super::CommandError::from(closed).to_string());
            }
        };
        let Some(wait) = self.wait_for_move(id) else {
            return MoveOutcome::Nothing;
        };
        // The owed result first, as every writer of a journal (ADR-095 Decision 6).
        match self.tried_barrier(id, &|| self.wall_now()) {
            Barrier::Open => {}
            // A result that a try of this process settles holds the move until it settles. A row
            // that a start left for a later start never settles in this process, so the zone
            // stops with the reason of the row and its way out (R-W8A-004).
            Barrier::Owed { command, reason } if self.owed_settles_here(id) => {
                let reason = format!("{}{OWED}{reason}", wait.reason);
                self.set_wait(id, WaitKind::Owed { command }, &reason);
                return MoveOutcome::Waits(reason);
            }
            Barrier::Owed { reason, .. } => return self.lasting(id, &reason),
            Barrier::Stopped { reason } => {
                self.drop_wait(id);
                return MoveOutcome::Stopped(reason);
            }
        }
        let Some(live) = self.live.clone() else {
            return MoveOutcome::Failed(String::from("no configuration is published"));
        };
        // The checks before the repair, so a zone that another stop holds gets no journal made
        // again, and after it, since the repair can stop the zone (R-W8A-002).
        if let Some(outcome) = self.held_otherwise(id, &live.snapshot()) {
            return outcome;
        }
        // A missing journal that is not lost is made again before the candidate is read
        // (W8-002), as every writer makes it before its row.
        if let Err(failure) = self.remake_missing(&applying, Writing::SerialMove, id) {
            return self.lasting(id, &failure.to_string());
        }
        let published = live.snapshot();
        if let Some(outcome) = self.held_otherwise(id, &published) {
            return outcome;
        }
        // The candidate as the wait holds it, where the head and the revision are still its own.
        // Else the zone as its files and its journal give it now, after the repair and the owed
        // result, under this one hold of the lock (Q8 of the plan pass).
        let kept = (self.head(id) == wait.head && published.revision == wait.revision)
            .then(|| wait.candidate(id).cloned())
            .flatten();
        let candidate = match kept {
            Some(zone) => zone,
            None => match self.zone_as_read(id, published.revision) {
                Ok(zone) => zone,
                Err(reason) => return self.lasting(id, &reason),
            },
        };
        let Some((row, held)) = self.row_of(&candidate) else {
            return self.lasting(id, "the serial witness is not open");
        };
        let scheme = candidate
            .overrides()
            .serial()
            .unwrap_or_else(|| published.server.zone_defaults().serial());
        let (lost, at) = (self.witness_lost(), self.wall_now());
        match Witnessed::judge(
            held.as_ref(),
            lost,
            (candidate.soa().serial, candidate.digest()),
            scheme,
            system_time(at),
        ) {
            Judgment::MovePast { to, reason } => self.write_move(
                (&applying, &live),
                id,
                (&candidate, to, reason),
                (row.as_ref(), now, at),
            ),
            Judgment::Same => self.lift(id, &live, candidate, None),
            Judgment::Ahead => {
                let written = served_row(&candidate, row.as_ref(), at);
                self.lift(id, &live, candidate, Some(written))
            }
            // The stop of the gate, with its way out (R-W8A-006).
            Judgment::Stop(stop) => {
                let reason = self
                    .witness_lock()
                    .as_ref()
                    .map(|held| held.stop_text(&candidate, row.as_ref(), stop))
                    .unwrap_or_default();
                self.drop_wait(id);
                self.stop_zone(id, &reason);
                MoveOutcome::Stopped(reason)
            }
        }
    }

    /// Wake the move of zone `id` that waits for the owed result of `command`, which a try of
    /// the barrier settled (R-W8-003). It wakes where the wait names that command, the zone is
    /// not `gone`, and the wait holds the revision that runs: the move then reads the zone again
    /// where its head moved, and judges it again (Q8). Else the zone that the move judged is gone
    /// or no longer known, and the wait turns into a stop that lasts until the process ends, so
    /// no publish serves the zone unjudged. The queue runs the move at its next turn, never from
    /// inside the lock that the try holds.
    pub(in crate::command) fn wake_owed_move(
        &self,
        id: &zone::ZoneId,
        command: &CommandId,
        gone: bool,
    ) {
        let waited = self
            .witness_lock()
            .as_ref()
            .and_then(|held| held.waits.get(id))
            .and_then(|wait| match &wait.kind {
                WaitKind::Owed { command } => Some((command.clone(), wait.revision)),
                _ => None,
            });
        let Some((waited, revision)) = waited else {
            return;
        };
        if waited.as_ref() != Some(command) {
            return;
        }
        let running = self.live.as_ref().map(|live| live.revision());
        // A stop that holds the zone until the process ends, such as one for its journal that a
        // generation found, keeps its own reason: the wait goes, and that reason stays published
        // (R-W9-003).
        let lasting = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned();
        if let Some(reason) = lasting {
            self.drop_wait(id);
            self.stop_zone(id, &reason);
            return;
        }
        if gone || running != Some(revision) {
            self.lasting(
                id,
                "the result of a change of records that the move waited for settled, and the \
                 zone that the move judged is gone, so the next start judges it",
            );
            return;
        }
        let woken = self
            .witness_lock()
            .as_mut()
            .and_then(|held| held.waits.get_mut(id))
            .map(|wait| {
                wait.kind = WaitKind::Move;
                // The reason of the move again, with no word of the result that settled.
                if let Some(reason) = wait.reason.split(OWED).next() {
                    wait.reason = Arc::from(reason);
                }
                Arc::clone(&wait.reason)
            });
        // The stop that the zone publishes is the reason of its wait, which the checks of the
        // move read as the move's own, so the new reason is published, once the lock of the
        // witness is let go (R-W82-002).
        if let (Some(reason), Some(live)) = (woken, &self.live) {
            let published = live.snapshot();
            live.publish_zones(
                Arc::new(published.zones.with_stopped(&[(id.clone(), reason)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit(zones);
                    }
                },
            );
        }
        tracing::info!(zone = %id, %command, "the move of the serial of a zone wakes: the result that it waited for settled");
    }

    /// Keep, in the wait of each zone, the head that `replayed` gives it, where its head stays
    /// `Unsettled`, and nothing elsewhere: the evidence of the last generation's replay of a zone
    /// that owes a result (ADR-300, W9-005).
    pub(in crate::command) fn note_replayed_heads(
        &self,
        replayed: &dyn Fn(&zone::ZoneId) -> Option<Head>,
    ) {
        let ids: Vec<zone::ZoneId> = self
            .witness_lock()
            .as_ref()
            .map(|held| held.waits.keys().cloned().collect())
            .unwrap_or_default();
        let evidence: Vec<(zone::ZoneId, Option<Head>)> = ids
            .into_iter()
            .map(|id| {
                let unsettled = matches!(self.head(&id), Some(Head::Unsettled { .. }));
                let head = replayed(&id).filter(|_| unsettled);
                (id, head)
            })
            .collect();
        if let Some(held) = self.witness_lock().as_mut() {
            for (id, head) in evidence {
                if let Some(wait) = held.waits.get_mut(&id) {
                    wait.replayed = head;
                }
            }
        }
    }

    /// Give the head of zone `id` back after the result of `command` settled with `restore`, the
    /// head that the result names, where the zone waits for its move and a generation ran since
    /// (ADR-300, which amends ADR-095 Decision 6 for this case alone). It comes back only where
    /// everything agrees: the wait names that command or waits for its move with no command, the
    /// head is still `Unsettled` at the place of `restore`, and the replay of the generation that
    /// runs gave the zone that place, in the same journal, with the same history. That generation
    /// read the journal to its end under the lock of the applier, and the barrier held every writer
    /// of the journal since, so the zone that serves holds the journal up to that place. Else the
    /// head stays, and the move stops the zone until a start, as before.
    pub(in crate::command) fn reconcile_waiting_head(
        &self,
        id: &zone::ZoneId,
        command: &CommandId,
        restore: Head,
    ) {
        let Head::At { place, history, .. } = restore else {
            return;
        };
        if self.head(id) != Some(Head::Unsettled { known: place }) {
            return;
        }
        let running = self.live.as_ref().map(|live| live.revision());
        let evidence = self
            .witness_lock()
            .as_ref()
            .and_then(|held| held.waits.get(id))
            .filter(|wait| match &wait.kind {
                WaitKind::Move => true,
                WaitKind::Owed { command: owed } => {
                    owed.as_ref().is_none_or(|owed| owed == command)
                }
                _ => false,
            })
            .filter(|wait| Some(wait.revision) == running)
            .and_then(|wait| wait.replayed);
        let Some(Head::At {
            place: replayed,
            history: read,
            revision,
            header_base,
        }) = evidence
        else {
            return;
        };
        if replayed != place || read != history || Some(revision) != running {
            return;
        }
        self.set_head(
            id,
            Head::At {
                place,
                history,
                revision,
                header_base,
            },
        );
        tracing::info!(zone = %id, %command, revision, "the head of a zone whose move waited for a settled result comes back from the replay of the generation that runs");
    }

    /// Wake the move of zone `id` that waits for a thaw, once the thaw of the zone landed in its
    /// journal (R-W8A-007). The publish of the thaw keeps the zone stopped, and the queue moves it
    /// at its next turn, from the zone as the thaw left it.
    pub(in crate::command) fn wake_thawed_move(&self, id: &zone::ZoneId) {
        if let Some(wait) = self
            .witness_lock()
            .as_mut()
            .and_then(|held| held.waits.get_mut(id))
            .filter(|wait| wait.kind == WaitKind::Frozen)
        {
            wait.kind = WaitKind::Move;
            wait.reason = Arc::from(format!(
                "{STOP_WAITS}: zone {id} is thawed, and its serial moves past the serial that it \
                 served before the zone serves"
            ));
            tracing::info!(zone = %id, "the move of the serial of a zone wakes: the zone is thawed");
        }
    }

    /// Whether the result that zone `id` owes is one that a try of this process can settle, as
    /// a change of records of this process is. A row that a start left, a command that the start
    /// could not tell and a row that does not read wait for a start.
    fn owed_settles_here(&self, id: &zone::ZoneId) -> bool {
        let owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if owed.contains_key(&None) {
            return false;
        }
        matches!(owed.get(&Some(id.clone())), Some(Owed::Result(result)) if result.tries())
    }

    /// The wait of zone `id` for its move, where it is of the kind `Move`.
    fn wait_for_move(&self, id: &zone::ZoneId) -> Option<super::Wait> {
        self.witness_lock()
            .as_ref()
            .and_then(|held| held.waits.get(id))
            .filter(|wait| wait.kind == WaitKind::Move)
            .cloned()
    }

    /// Why zone `id` is held by something other than its wait, where it is, with the wait
    /// dropped or turned: another stop of this process, of the start, a head that did not
    /// settle, a zone gone or turned off, or a freeze.
    fn held_otherwise(
        &self,
        id: &zone::ZoneId,
        published: &crate::live::Snapshot,
    ) -> Option<MoveOutcome> {
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned();
        let started = self
            .start_stops_of(&published.zones)
            .into_iter()
            .find(|(stopped, _)| stopped == id)
            .map(|(_, reason)| reason);
        if let Some(reason) = stopped.or(started) {
            self.drop_wait(id);
            return Some(MoveOutcome::Stopped(reason.to_string()));
        }
        if matches!(self.head(id), Some(Head::Unsettled { .. })) {
            return Some(self.lasting(id, "the last append of the zone did not settle"));
        }
        let held = published
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id);
        match held {
            None => {
                self.drop_wait(id);
                return Some(MoveOutcome::Nothing);
            }
            // The queue does no work for a zone turned off, until a generation turns it on
            // (R-W8-005).
            Some(zone) if !zone.enabled() => {
                if let Some(wait) = self
                    .witness_lock()
                    .as_mut()
                    .and_then(|held| held.waits.get_mut(id))
                {
                    wait.kind = WaitKind::Off;
                }
                return Some(MoveOutcome::Waits(String::from("the zone is turned off")));
            }
            Some(_) => {}
        }
        let frozen = self
            .frozen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied();
        if let Some(freeze) = frozen {
            let reason = format!(
                "{STOP_WAITS}: zone {id} is frozen since the freeze at serial {}, and its serial \
                 moves past the serial it served. Run `tadoru zone thaw {id} --serial-bump`",
                freeze.serial
            );
            self.set_wait(id, WaitKind::Frozen, &reason);
            return Some(MoveOutcome::Waits(reason));
        }
        None
    }

    /// The row of the apex of `zone`, and the row as the judgment reads it.
    fn row_of(&self, zone: &zone::Zone) -> Option<(Option<WitnessRow>, Option<Witnessed>)> {
        let held = self.witness_lock();
        let held = held.as_ref()?;
        let row = held.rows.get(&apex_of(zone)).cloned();
        let witnessed = row.as_ref().and_then(witnessed_of);
        Some((row, witnessed))
    }

    /// Whether the witness holds the mark of a lost history.
    fn witness_lost(&self) -> bool {
        self.witness_lock().as_ref().is_some_and(|held| held.lost)
    }

    /// Write `row` through the store, one transaction and one sync, and hold it in memory.
    fn write_row(&self, row: &WitnessRow) -> Result<(), String> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Err(String::from("the serial witness is not open"));
        };
        held.store
            .record(&[WitnessWrite::Serve(row.clone())])
            .map_err(|error| error.to_string())?;
        let kept = held.rows.get(&row.apex).and_then(|old| old.max_expire);
        let mut row = row.clone();
        row.max_expire = row.max_expire.max(kept);
        held.rows.insert(row.apex.clone(), row);
        Ok(())
    }

    /// Lift the wait of zone `id` with no move: the judgment under the lock found it at its row,
    /// or ahead of it, whose row `written` comes first. The zone serves `candidate`.
    fn lift(
        &self,
        id: &zone::ZoneId,
        live: &crate::live::Live,
        candidate: zone::Zone,
        written: Option<WitnessRow>,
    ) -> MoveOutcome {
        if let Some(row) = written
            && let Err(error) = self.write_row(&row)
        {
            return self.failed(
                id,
                &format!("the write of the serial witness failed: {error}"),
            );
        }
        self.drop_wait(id);
        let published = live.snapshot();
        match published.zones.with_zone(candidate) {
            Ok(zones) => {
                live.publish_zones(Arc::new(zones), |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit(zones);
                    }
                });
                MoveOutcome::Lifted
            }
            Err(error) => self.lasting(id, &error.to_string()),
        }
    }

    /// Turn the wait of zone `id` into the kind `kind` with `reason`, and publish the reason.
    fn set_wait(&self, id: &zone::ZoneId, kind: WaitKind, reason: &str) {
        let reason: Arc<str> = Arc::from(reason);
        if let Some(wait) = self
            .witness_lock()
            .as_mut()
            .and_then(|held| held.waits.get_mut(id))
        {
            wait.kind = kind;
            wait.reason = Arc::clone(&reason);
        }
        if let Some(live) = &self.live {
            let published = live.snapshot();
            live.publish_zones(
                Arc::new(published.zones.with_stopped(&[(id.clone(), reason)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit(zones);
                    }
                },
            );
        }
    }

    /// Drop the wait of zone `id`.
    fn drop_wait(&self, id: &zone::ZoneId) {
        if let Some(held) = self.witness_lock().as_mut() {
            held.waits.remove(id);
        }
    }

    /// A check refused the move of zone `id` for `reason`, before any write of its source: the
    /// zone keeps its wait, of the kind `Refused`, which a generation turns back into `Move`
    /// (R-W8-004).
    fn refused(&self, id: &zone::ZoneId, reason: &str) -> MoveOutcome {
        let text = format!(
            "{STOP_WAITS}: the move of the serial of zone {id} is refused, and the zone serves \
             again after a change of the configuration that lets it move: {reason}"
        );
        tracing::error!(zone = %id, %reason, "a zone serves nothing: its serial cannot move past the serial it served");
        self.set_wait(id, WaitKind::Refused, &text);
        MoveOutcome::Refused(text)
    }

    /// A write of the move of zone `id` whose outcome is not clear failed for `reason`: the zone
    /// keeps its wait, of the kind `Failed`, until a restart (Q4 of the plan pass).
    fn failed(&self, id: &zone::ZoneId, reason: &str) -> MoveOutcome {
        let text = format!(
            "{STOP_WAITS}: the move of the serial of zone {id} failed, and the zone serves again \
             after a restart: {reason}"
        );
        tracing::error!(zone = %id, %reason, "a zone serves nothing: its serial cannot move past the serial it served");
        self.set_wait(id, WaitKind::Failed, &text);
        MoveOutcome::Failed(text)
    }

    /// The move of zone `id` cannot be made for `reason`, which holds the zone until the process
    /// ends, as a stop of its journal: the wait goes, and a lasting stop takes its place, so no
    /// later publish serves the zone unjudged.
    fn lasting(&self, id: &zone::ZoneId, reason: &str) -> MoveOutcome {
        let text = format!("{STOP_WAITS}: the serial of zone {id} cannot move: {reason}");
        self.drop_wait(id);
        self.stop_zone(id, &text);
        MoveOutcome::Stopped(text)
    }
}
