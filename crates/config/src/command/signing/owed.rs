//! The owner of a change of signed zones at a start, and the end of such a change: its result in
//! the ledger, then what it leaves, then its record in the store.
//!
//! The order is the order of what a cut can leave. The result is proven before the ledger names it,
//! the files go before the record that says whose they are, and each step can run twice.

use std::sync::Arc;

use signer::KeyFileId;
use state::{
    DecisionHead, DecisionKind, DecisionResult, SigningDecision, StoreError, StoredTarget,
    TargetState,
};
use tadoru_core::{CommandId, CommandState, Revision, UnixSeconds};
use zone::ZoneId;

use super::end::{self, Prepared};
use super::guard::Protected;
use super::next_keys::{self, Ended, NextFile};
use super::retired_keys;
use super::walk::{self, Waits};
use crate::command::applying::Purpose;
use crate::command::applying::owner::State;
use crate::command::{CommandError, ConfigManager, Locked};

/// Why a row of a command that no decision and no generation followed is `failed`.
const NOT_STAGED: &str = "the server stopped before this was staged";

/// Why a staged row that changes a signed zone, and that no decision followed, is `failed`.
const NOT_DECIDED: &str = "the server stopped before this was decided";

impl ConfigManager {
    /// Try each last write that a change of signed zones left, for a pass of the watcher that waits
    /// for it. An applier that closes tries nothing: the next start does.
    pub(crate) fn settle_signing(&self, now: UnixSeconds) {
        if let Ok(applying) = self.hold_for(Purpose::Ledger) {
            applying.locked().retry_signing(now);
        }
    }
}

impl Locked<'_> {
    /// Go on with each change of signed zones that the store still holds, before a start finishes
    /// anything else: the open one, then each one whose end has a step left. What does not end stays
    /// with the owner, and the rest of the start leaves every staged generation as it is.
    ///
    /// It first deletes what a cut proof of a file system left. A store with no decision is then one
    /// look at a list in memory.
    ///
    /// # Errors
    ///
    /// The read of the store that failed after a write that can be on the disk. What this process
    /// holds can then lack a hold or a row, so the start must publish nothing from it.
    pub(in crate::command) fn signing_at_start(
        &self,
        now: UnixSeconds,
    ) -> Result<(), CommandError> {
        self.remove_probes();
        let Some(protected) = self.protected_names() else {
            return Ok(());
        };
        let mut decisions: Vec<&DecisionHead> = protected.decisions().iter().collect();
        decisions.sort_by_key(|head| head.end.is_some());
        for head in decisions {
            if !matches!(head.kind, DecisionKind::Generation { .. }) && head.end.is_some() {
                // The result of a change with no generation is in no row that this build writes.
                continue;
            }
            let command = &head.command;
            if !matches!(head.kind, DecisionKind::Generation { .. }) {
                self.owner().put(command, Some(State::OtherKind));
                tracing::error!(
                    %command,
                    "this build does not carry out an open change of signed zones of this kind, so \
                     no other change is taken. A build that knows the kind ends it at its start"
                );
                continue;
            }
            let ended = match head.end {
                Some(_) => Ok(()),
                None => {
                    self.owner().put(command, Some(State::Walking));
                    self.walk(command, now)
                }
            };
            if let Err(Waits(problem)) = ended {
                tracing::error!(
                    %command,
                    problem,
                    "a change of signed zones did not end, so no other change is taken. The next \
                     start tries it again"
                );
                continue;
            }
            // Nothing is published yet, so nothing that a client sees is behind the rows.
            self.owner().put(command, Some(State::Publishing));
            self.signing_ended(command, now);
        }
        self.reads_what_it_wrote()?;
        if let (Some(facts), Some(open)) = (self.protected_names(), &self.key_files) {
            // First, because a key file that has its place again lets a prepared one go.
            retired_keys::settle(open, &facts, |id| self.said_name(id).map(|(name, _)| name));
            next_keys::sweep(open, &facts);
        }
        Ok(())
    }

    /// Delete the files that a cut proof of the file system left in the directory of a zone, also of
    /// one that is not signed: a proof runs before the zone has a key. They are empty and nothing
    /// reads them, so a failure is a line of the log and stops nothing.
    fn remove_probes(&self) {
        match zone_store::signed_zones::remove_probes(&self.roots.state.path) {
            Ok(failed) => {
                for (zone, error) in failed {
                    tracing::warn!(
                        zone = zone.as_str(),
                        error = error.to_string(),
                        "the files that a proof of the file system left stay, and the next start \
                         tries again"
                    );
                }
            }
            Err(error) => tracing::warn!(
                error = error.to_string(),
                "the zones were not looked at for the files that a proof of the file system left"
            ),
        }
    }

    /// Delete the prepared key file of each zone of the ended change `decision` that has another key
    /// file after it. Where the change was made, the rename took that file, so none is there. A file
    /// that stays keeps the keys of its own zone from a change and stops nothing else.
    ///
    /// Each zone has its turn, and then the first step that failed is the answer. Only the decision
    /// has the pair of key files that lets the file of a held name go, so it stays until each step
    /// worked.
    pub(super) fn drop_next_keys(&self, decision: &SigningDecision) -> Result<(), Waits> {
        let changes = |target: &&StoredTarget| target.target.key_before != target.target.key_after;
        let mut changed = decision.targets.iter().filter(changes).peekable();
        if changed.peek().is_none() {
            return Ok(());
        }
        let (Some(facts), Some(open)) = (self.protected_names(), &self.key_files) else {
            return Ok(());
        };
        let files = match open() {
            Ok(files) => files,
            Err(fault) if next_keys::is_temporary(fault) => {
                return Err(Waits(format!("the key files did not open: {fault}")));
            }
            // It stays so until a person acts, and that must not hold each other generation. The pair of
            // this change is lost then, so the file of a held name stays.
            Err(fault) => {
                tracing::warn!(
                    %fault,
                    "the prepared key files of an ended change were not looked at. If a change of the \
                     keys of a zone says later that a prepared key file is there, stop the server and \
                     move keys.toml.next of that zone out of the state directory. Keep it"
                );
                return Ok(());
            }
        };
        let mut failed = None;
        for StoredTarget { target, .. } in changed {
            let Ok(id) = ZoneId::new(&target.zone_id) else {
                continue;
            };
            let ended = Ended {
                from: target.key_before.map(KeyFileId::from_octets),
                to: target.key_after.map(KeyFileId::from_octets),
            };
            match next_keys::drop_next(&*files, &facts, &id, Some(ended)) {
                Ok(NextFile::Gone) => {}
                Err(fault) => {
                    failed.get_or_insert_with(|| {
                        format!("zone {id}: its prepared key file was not settled: {fault}")
                    });
                }
                stays => next_keys::say(&id, stays),
            }
        }
        failed.map_or(Ok(()), |problem| Err(Waits(problem)))
    }

    fn protected_names(&self) -> Option<Arc<Protected>> {
        self.witness_lock().as_ref().map(|held| held.protected())
    }

    /// Read the store once more where no read worked after the last write of a change.
    fn reads_what_it_wrote(&self) -> Result<(), CommandError> {
        let mut held = self.witness_lock();
        match held.as_mut().filter(|held| held.is_behind()) {
            Some(held) => held.reload().map_err(|error| {
                CommandError::Storage(StoreError::Failed {
                    operation: "reading the serial witness again after a write of a change of \
                                signed zones",
                    problem: format!("{error}. Nothing is served. Fix the cause and start again"),
                })
            }),
            None => Ok(()),
        }
    }

    /// Try again each step that a change of signed zones left.
    pub(super) fn retry_signing(&self, now: UnixSeconds) {
        for (command, state) in self.owner().held() {
            self.retry_one(&command, state, now);
        }
    }

    /// Try again the step that `command` left in `state`. A change that this process decided goes on
    /// from its state. The set that a start published came from the rows of the change, so an end
    /// that was not proven then needs its proof alone. A change that a start left open is not tried
    /// here: its zones are stopped, and the next start tries it before anything is published.
    pub(super) fn retry_one(&self, command: &CommandId, state: State, now: UnixSeconds) {
        if self.retry_change(command, state, now) {
            return;
        }
        match state {
            State::Publishing | State::Result => self.signing_ended(command, now),
            State::Dropping => {
                self.write_off(command, now);
            }
            State::Deciding | State::Walking | State::OtherKind => {}
        }
    }

    /// Finish the ended change `command`, and let the owner go once the last step is durable.
    pub(super) fn signing_ended(&self, command: &CommandId, now: UnixSeconds) {
        match self.finish_ended(command, now) {
            Ok(()) => self.owner().put(command, None),
            Err(Waits(problem)) => tracing::warn!(
                %command,
                problem,
                "the end of a change of signed zones has a step left, and no other generation is \
                 taken until it worked"
            ),
        }
    }

    fn finish_ended(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let current = self.generations.current()?;
        let Some(decision) = self.decision_of(command)? else {
            // An earlier try forgot it, as its last step.
            return Ok(());
        };
        // So the ledger never says more than the store.
        let decision = match self.proven(&decision, current, now)? {
            Some(decision) if walk::is_settled(&decision) => decision,
            _ => return Err(Waits(String::from("its end is not proven"))),
        };
        self.owner().put(command, Some(State::Result));

        let failed = self.say_result(&decision, current, now)?;
        if let Some(revision) = failed {
            self.generations.discard(revision)?;
        }
        for stored in &decision.targets {
            if stored.state == TargetState::Done {
                continue;
            }
            let Ok(id) = ZoneId::new(&stored.target.zone_id) else {
                continue;
            };
            if let Prepared::Stays(why) = end::discard_own(&self.roots.state.path, &id, command)? {
                tracing::warn!(zone = %id, why, "a prepared signed version stays");
            }
        }
        self.drop_next_keys(&decision)?;
        if decision.head.end.is_some() {
            self.on_store(current, |store, basis| {
                store.forget_decision(command, basis)
            })?;
        } else {
            // The record says which key file still goes, so it stays, and it holds no other writer.
            tracing::warn!(
                %command,
                "a change of signed zones is made, and the cleanup of a key file is left"
            );
        }
        Ok(())
    }

    /// Write how `decision` ended into the row of its command, where that row is the one of its
    /// generation and has no final state. It gives the revision that never ran, which then goes. A
    /// restore can bring a ledger in which the number belongs to another command, or in which it
    /// ran, and then no revision goes.
    fn say_result(
        &self,
        decision: &SigningDecision,
        current: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<Revision>, Waits> {
        let head = &decision.head;
        let DecisionKind::Generation { revision, .. } = head.kind else {
            return Ok(None);
        };
        let revision = Revision::new(revision);
        let runs = match head.end.as_ref().map(|end| end.result) {
            // With no end a cleanup is left, and that is only so after the pointer moved.
            None | Some(DecisionResult::Applied) => true,
            Some(DecisionResult::Failed) => false,
            // A restore ended it, and the pointer says on which side.
            Some(DecisionResult::Void) => current == Some(revision),
        };
        let row = self.control.get(&head.command)?;
        let row = row.filter(|row| row.revision == Some(revision));
        let is_own = match &row {
            Some(row) => row.state != CommandState::Activated,
            None => self.control.by_revision(revision)?.is_none(),
        };
        match row {
            Some(row) if !matches!(row.state, CommandState::Received | CommandState::Staged) => {}
            Some(_) => {
                let problem = head.end.as_ref().and_then(|end| end.problem.clone());
                let (state, problem) = match runs {
                    true => (CommandState::Activated, left_out(decision)),
                    false => (
                        CommandState::Failed,
                        Some(problem.unwrap_or_else(|| {
                            String::from("a restore ended the change before it ran")
                        })),
                    ),
                };
                self.control
                    .set_state(&head.command, state, problem.as_deref(), now)?;
                tracing::warn!(
                    command = %head.command,
                    revision = revision.value(),
                    state = state.label(),
                    "the ledger has the end of a change of signed zones"
                );
            }
            None => tracing::warn!(
                command = %head.command,
                revision = revision.value(),
                "the ledger has no row for a change of signed zones that ended"
            ),
        }
        Ok((!runs && is_own && current != Some(revision)).then_some(revision))
    }

    /// Write off `command`, which has a revision and did not get as far as the pointer: it was not
    /// staged, or it changes a signed zone and no decision followed. The versions that this process
    /// made for it go first, and then the directory: a row
    /// that says `failed` is never finished, so nothing would look for it again. Where a step fails
    /// the owner keeps the command, and its row stays as it is. Whether it went.
    pub(in crate::command) fn write_off(&self, command: &CommandId, now: UnixSeconds) -> bool {
        match self.try_write_off(command, now) {
            Ok(()) => {
                self.owner().put(command, None);
                true
            }
            Err(error) => {
                tracing::error!(
                    %command,
                    error = %error.logged(),
                    "a command that did not reach its end could not be written off, and no other \
                     generation is taken until it is"
                );
                self.owner().put(command, Some(State::Dropping));
                false
            }
        }
    }

    fn try_write_off(&self, command: &CommandId, now: UnixSeconds) -> Result<(), CommandError> {
        let (zones, own) = self.changes().dropped(command).unzip();
        for id in zones.iter().flatten() {
            let gone = end::discard_own(&self.roots.state.path, id, command);
            let gone = gone.map_err(|error| {
                CommandError::Storage(StoreError::Failed {
                    operation: "deleting a prepared signed version",
                    problem: error.to_string(),
                })
            })?;
            if let Prepared::Stays(why) = gone {
                tracing::warn!(zone = %id, why, "a prepared signed version stays");
            }
        }
        let row = self.control.get(command)?;
        let Some(row) = row else {
            return Ok(());
        };
        let why = match row.state {
            CommandState::Received => NOT_STAGED,
            CommandState::Staged => NOT_DECIDED,
            _ => return Ok(()),
        };
        let why = own.as_deref().unwrap_or(why);
        if let Some(revision) = row.revision {
            self.generations.discard(revision)?;
        }
        self.control
            .set_state(command, CommandState::Failed, Some(why), now)?;
        Ok(())
    }
}

/// The zones of `decision` whose signed version failed, for the row of a change that runs.
fn left_out(decision: &SigningDecision) -> Option<String> {
    let failed: Vec<String> = decision
        .targets
        .iter()
        .filter(|stored| stored.state == TargetState::Failed)
        .map(|stored| {
            let problem = stored.problem.as_deref().unwrap_or("no reason is recorded");
            format!("zone {}: {problem}", stored.target.zone_id)
        })
        .collect();
    let void = decision
        .head
        .end
        .as_ref()
        .is_some_and(|end| end.result == DecisionResult::Void);
    match (void, failed.is_empty()) {
        (true, _) => Some(String::from("a restore ended the rest of the change")),
        (false, true) => None,
        (false, false) => Some(failed.join("; ")),
    }
}
