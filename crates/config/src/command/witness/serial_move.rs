//! `Payload::SerialMove`, the eighth writer of a journal.
//!
//! A zone that the serve gate judged `MovePast` waits, stopped, for its move. The move runs as any
//! writer of a journal, under one hold of the lock of the applier: the owed result first, the stop
//! checks, the repair of a missing journal, the stop checks again, the candidate, and the judgment
//! again. A zone at its row, or ahead of it, serves with no move. Else the move writes
//! (`write.rs`): the plan, the row of the ledger, the first journal of a zone that has none, the
//! group, its append, the row of the witness, the publish, and the finish of the ledger. Only the
//! last step serves, and the zone stays stopped until then.

use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{WitnessRow, WitnessWrite};
use tadoru_core::CommandId;
use zone::{Judgment, Witnessed};

use super::super::{ConfigManager, Owed, Shut};
use super::gate::{BoundLine, served_row, system_time, witnessed_of};
use super::{STOP_WAITS, WaitKind, apex_of};
use crate::command::WitnessHandle;
use crate::command::applying::Purpose;
use crate::command::journal::record_submit::Barrier;
use crate::command::journal::updates::{Head, Writing};

mod write;

/// The step of a move after which a test makes the process crash. A build without the hooks
/// crashes at none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum MoveCrash {
    /// The row of the ledger, before the first journal and the append.
    Ledger,
    /// The append, before the row of the witness.
    Append,
    /// The row of the witness, before the publish.
    Row,
    /// The publish, before the finish of the ledger.
    Publish,
}

/// What one move of a serial came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The zone waits for no move: another path settled it.
    Nothing,
    /// The serial moved from `from` to `to` in `steps` transactions, and the zone serves.
    Moved {
        from: Serial,
        to: Serial,
        steps: usize,
    },
    /// The judgment under the lock found the zone at its row or ahead of it, and the zone serves
    /// with no move.
    Lifted,
    /// The move waits, and the zone stays stopped: for an owed result, a freeze, a zone turned off,
    /// or a change of signed zones that is not at its end.
    Waits(String),
    /// The zone stopped for another reason, which holds it until the process ends.
    Stopped(String),
    /// A check refused the move before any write of its source, and the zone stays stopped until a
    /// change of the configuration, which moves it again.
    Refused(String),
    /// A write whose outcome is not clear failed, and the zone stays stopped until a restart.
    Failed(String),
}

/// The words that the reason of a wait for an owed result adds to the reason of its move.
const OWED: &str = ", and it waits for the result of a change of records: ";

impl WitnessHandle<'_> {
    /// Run each move that waits, one zone after the other, each under its own hold of the lock of
    /// the applier, at `now`. The start runs it right after its replay, and the binary at each tick
    /// of the checkpoints, never from inside the lock. It gives the outcome of each. A wait of
    /// another kind than `Move` takes no work here.
    pub fn run_serial_moves(self, now: UnixSeconds) -> Vec<(zone::ZoneId, MoveOutcome)> {
        let queued: Vec<zone::ZoneId> = self
            .manager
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
                let outcome = self.manager.submit_serial_move(&id, now.value());
                (id, outcome)
            })
            .collect()
    }
}

impl ConfigManager {
    /// Move the serial of zone `id` past the serial that its apex served, where the zone waits
    /// for that move, at `now`.
    fn submit_serial_move(&self, id: &zone::ZoneId, now: i64) -> MoveOutcome {
        let applying = match self.hold_for(Purpose::Write) {
            Ok(applying) => applying,
            Err(shut @ Shut::NotSettled { .. }) => {
                return MoveOutcome::Waits(super::CommandError::from(shut).to_string());
            }
            Err(shut @ Shut::Stopping) => {
                return MoveOutcome::Failed(super::CommandError::from(shut).to_string());
            }
        };
        let Some(wait) = self.wait_for_move(id) else {
            return MoveOutcome::Nothing;
        };
        // The owed result first, as every writer of a journal.
        match applying.locked().tried_barrier(id, &|| self.wall_now()) {
            Barrier::Open => {}
            // A result that a try of this process settles holds the move until it settles. A row
            // that a start left for a later start never settles in this process, so the zone stops
            // with the reason of the row and its way out.
            Barrier::Owed { command, reason } if self.owed_settles_here(id) => {
                let reason = format!("{}{OWED}{reason}", wait.reason);
                self.set_wait(id, WaitKind::Owed { command }, &reason);
                return MoveOutcome::Waits(reason);
            }
            Barrier::Owed { reason, .. } | Barrier::Waits { reason } => {
                return applying.locked().lasting(id, &reason);
            }
            Barrier::Stopped { reason } => {
                self.drop_wait(id);
                return MoveOutcome::Stopped(reason);
            }
            // A secondary takes its serial from its primaries alone, so the move is dropped and
            // writes nothing.
            Barrier::Kind { .. } => {
                self.drop_wait(id);
                return MoveOutcome::Nothing;
            }
        }
        let Some(live) = self.live.clone() else {
            return MoveOutcome::Failed(String::from("no configuration is published"));
        };
        // The checks before the repair, so a zone that another stop holds gets no journal made
        // again, and after it, since the repair can stop the zone.
        if let Some(outcome) = applying.locked().held_otherwise(id, &live.snapshot()) {
            return outcome;
        }
        // A missing journal that is not lost is made again before the candidate is read, as every
        // writer makes it before its row.
        if let Err(failure) = self.remake_missing(&applying, Writing::SerialMove, id) {
            return applying.locked().lasting(id, &failure.to_string());
        }
        let published = live.snapshot();
        if let Some(outcome) = applying.locked().held_otherwise(id, &published) {
            return outcome;
        }
        // The candidate as the wait holds it, where the head and the revision are still its own.
        // Else the zone as its files and its journal give it now, after the repair and the owed
        // result, under this one hold of the lock.
        let kept = (self.head(id) == wait.head && published.revision == wait.revision)
            .then(|| wait.candidate(id).cloned())
            .flatten();
        let candidate = match kept {
            Some(zone) => zone,
            None => match self.zone_as_read(id, published.revision.value()) {
                Ok(zone) => zone,
                Err(reason) => return applying.locked().lasting(id, &reason),
            },
        };
        let Some((row, held)) = self.row_of(&candidate) else {
            return applying
                .locked()
                .lasting(id, "the serial witness is not open");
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
            Judgment::Same => applying.locked().lift(id, &live, candidate, None),
            Judgment::Ahead => {
                let written = served_row(&candidate, row.as_ref(), at);
                applying.locked().lift(id, &live, candidate, Some(written))
            }
            // The stop of the gate, with its way out.
            Judgment::Stop(stop) => {
                let reason = self
                    .witness_lock()
                    .as_ref()
                    .map(|held| held.stop_text(&candidate, row.as_ref(), stop))
                    .unwrap_or_default();
                self.drop_wait(id);
                applying.locked().stop_zone(id, &reason);
                if stop == zone::WitnessStop::Bound {
                    BoundLine::of(&candidate, row.as_ref()).log();
                }
                MoveOutcome::Stopped(reason)
            }
        }
    }
}

impl crate::command::Locked<'_> {
    /// Wake the move of zone `id` that waits for the owed result of `command`, which a try of the
    /// barrier settled. It wakes where the wait names that command, the zone is not `gone`, and the
    /// wait holds the revision that runs: the move then reads the zone again where its head moved,
    /// and judges it again. Else the zone that the move judged is gone or no longer known, and the
    /// wait turns into a stop that lasts until the process ends, so no publish serves the zone
    /// unjudged. The queue runs the move at its next turn, never from inside the lock that the try
    /// holds.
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
        // generation found, keeps its own reason: the wait goes, and that reason stays published.
        let lasting = self.zone_book().stop_reason(id);
        if let Some(reason) = lasting {
            self.drop_wait(id);
            self.stop_zone(id, &reason);
            return;
        }
        if gone || running != Some(Revision::new(revision)) {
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
        // The stop that the zone publishes is the reason of its wait, which the checks of the move
        // read as the move's own, so the new reason is published, once the lock of the witness is
        // let go.
        if let (Some(reason), Some(live)) = (woken, &self.live) {
            let published = live.snapshot();
            live.publish_zones(
                Arc::new(published.zones.with_stopped(&[(id.clone(), reason)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit.commit_zones(zones);
                    }
                },
            );
        }
        tracing::info!(zone = %id, %command, "the move of the serial of a zone wakes: the result that it waited for settled");
    }
}

impl ConfigManager {
    /// Keep, in the wait of each zone, the head that `replayed` gives it, where its head stays
    /// `Unsettled`, and nothing elsewhere: the evidence of the last generation's replay of a zone
    /// that owes a result.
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
    /// head that the result names, where the zone waits for its move and a generation ran since. It
    /// comes back only where everything agrees: the wait names that command or waits for its move
    /// with no command, the head is still `Unsettled` at the place of `restore`, and the replay of
    /// the generation that runs gave the zone that place, in the same journal, with the same
    /// history. That generation read the journal to its end under the lock of the applier, and the
    /// barrier held every writer of the journal since, so the zone that serves holds the journal up
    /// to that place. Else the head stays, and the move stops the zone until a start, as before.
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
            .filter(|wait| Some(wait.revision) == running.map(Revision::value))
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
        if replayed != place || read != history || Some(revision) != running.map(Revision::value) {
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
}

impl crate::command::Locked<'_> {
    /// Why zone `id` is held by something other than its wait, where it is, with the wait
    /// dropped or turned: another stop of this process, of the start, a head that did not
    /// settle, a zone gone or turned off, or a freeze.
    fn held_otherwise(
        &self,
        id: &zone::ZoneId,
        published: &settings::live::Snapshot,
    ) -> Option<MoveOutcome> {
        let stopped = self.zone_book().stop_reason(id);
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
            // The queue does no work for a zone turned off, until a generation turns it on.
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
}

impl ConfigManager {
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

    /// Write `row` through the store, one transaction and one sync, and hold it in memory. A write
    /// that fails can be on the disk all the same, as after a failed sync, so the rows read back
    /// from the store, as for a writer: the copy of the serials and the warning of a spent arc
    /// follow what the disk holds. The caller stops the zone either way. Where the rows do not
    /// read back, the error says so too.
    fn write_row(&self, row: &WitnessRow) -> Result<(), String> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Err(String::from("the serial witness is not open"));
        };
        let Err(error) = held.store.record(&[WitnessWrite::Serve(row.clone())]) else {
            held.take_written([row]);
            return Ok(());
        };
        match held.reload() {
            Ok(()) => Err(error.to_string()),
            Err(read) => Err(format!("{error}. {}", super::unread_reason(&read))),
        }
    }
}

impl crate::command::Locked<'_> {
    /// Lift the wait of zone `id` with no move: the judgment under the lock found it at its row,
    /// or ahead of it, whose row `written` comes first. The zone serves `candidate`.
    fn lift(
        &self,
        id: &zone::ZoneId,
        live: &settings::live::Live,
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
                // The zone before was stopped, so its list starts empty. Every other zone keeps
                // its list.
                let fresh = super::lists::PublishedAs::Fresh {
                    id,
                    fresh: zone::Fresh::ServedNothing,
                };
                let (zones, emptied) = self.listed(zones, fresh);
                live.publish_zones(Arc::new(zones), |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit.commit_zones(zones);
                    }
                });
                emptied.log(*self);
                MoveOutcome::Lifted
            }
            Err(error) => self.lasting(id, &error.to_string()),
        }
    }
}

impl ConfigManager {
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
                        commit.commit_zones(zones);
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

    /// A check refused the move of zone `id` for `reason`, before any write of its source: the zone
    /// keeps its wait, of the kind `Refused`, which a generation turns back into `Move`.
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
    /// keeps its wait, of the kind `Failed`, until a restart.
    fn failed(&self, id: &zone::ZoneId, reason: &str) -> MoveOutcome {
        let text = format!(
            "{STOP_WAITS}: the move of the serial of zone {id} failed, and the zone serves again \
             after a restart: {reason}"
        );
        tracing::error!(zone = %id, %reason, "a zone serves nothing: its serial cannot move past the serial it served");
        self.set_wait(id, WaitKind::Failed, &text);
        MoveOutcome::Failed(text)
    }
}

impl crate::command::Locked<'_> {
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
