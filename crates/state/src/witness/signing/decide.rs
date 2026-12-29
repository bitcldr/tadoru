//! The decisions: one goes in, its targets settle or fail, and it goes once its receipt is durable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{Connection, Transaction, params};
use sqlite_base::part::{self, Part};
use tadoru_core::{CommandId, UnixSeconds};

use super::read::{self, CLEANUP_OVER, KEY_NOTE_OVER, frame_octets};
use super::{
    BaseRow, Cleanup, DebtEnd, DecisionEnd, DecisionHead, DecisionKind, DecisionResult, Frames,
    FramesOf, JournalEnd, KeyStood, MAX_ALL_FRAMES, MAX_DECISIONS, MAX_EVIDENCE, MAX_FRAMES,
    MAX_KEY_NOTE, MAX_RETIRED_NAME, MAX_SIGNED_ROWS, MAX_TARGETS, MAX_ZONE_ID, NewDecision, NewRow,
    Permission, RestsOn, SignedFact, SigningBasis, SigningDecision, SigningTarget, StoredTarget,
    TargetRollover, TargetRow, TargetState, WaitKind, cut, cut_to, in_use, rollovers,
};
use crate::error::StoreError;
use crate::witness::{
    Length, MAX_WITNESS_ROWS, MIGRATIONS, SerialWitness, WitnessRow, WitnessState, WitnessWrite,
    apex_text, apply, counted, hooks, inside_bound, read_file, serve_allows, set_rows, stored,
};

/// What is left of a decision after a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    /// The targets that are owed.
    pub owed: usize,
    /// The cleanups that are left.
    pub left: usize,
}

impl Settled {
    /// Whether the decision is ended, so its receipt can go to the ledger or the audit row.
    pub fn is_ended(self) -> bool {
        self.owed == 0 && self.left == 0
    }
}

/// The unsigned version that a target comes to with other frames than those of its decision
/// ([`SerialWitness::change_frames`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSource {
    pub row: NewRow,
    /// The digest of the source.
    pub source: [u8; 32],
    /// The frames that the journal needs still, or `None` for no more.
    pub frames: Option<Frames>,
    /// What the journal ends in with them.
    pub end: JournalEnd,
}

impl SerialWitness {
    /// The decision `command` with every target, its frames and its evidence, or `None`.
    ///
    /// # Errors
    ///
    /// A read that failed, and [`StoreError::Unreadable`] for a value that does not hold.
    pub fn decision(&self, command: &CommandId) -> Result<Option<SigningDecision>, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        read::decision(&transaction, command)
    }

    /// [`SerialWitness::decision`] of the state file under `state_root`, for a command with the server
    /// stopped that must write no page. The caller found the witness with [`SerialWitness::look`].
    ///
    /// # Errors
    ///
    /// The errors of the open to read alone, and those of [`SerialWitness::decision`].
    pub fn look_decision(
        state_root: &Path,
        command: &CommandId,
    ) -> Result<Option<SigningDecision>, StoreError> {
        let (mut connection, _) = part::open_part_read_only(state_root, Part::Serials, MIGRATIONS)?;
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        read::decision(&transaction, command)
    }

    /// Record the decision `new` at `now`, with the id of the last restore, in one transaction. Each
    /// target is owed after it, and nothing of a zone changed.
    ///
    /// A decision of the kind [`DecisionKind::Leave`] does its work in this transaction: each hold
    /// and each fact "served signed" that it names goes, each target is done, and the cleanup alone
    /// is left. A target with no zone has no cleanup, so a decision of those alone ends here.
    ///
    /// It runs the rules of [`SerialWitness::settle`] on each target first. So a decision that
    /// could not settle is refused here, before the caller changes a source. A target that adds a
    /// row to the witness keeps a place for it: every other write that adds a row counts it.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a decision whose parts do not hold together, for a
    /// command that stands already, for a target that the rows of the store do not allow, for a
    /// generation beside one that owes a target, for the last step of a rollover, which
    /// [`Self::decide_resting`] alone takes, and while the facts of the signing are lost.
    /// [`StoreError::SigningStale`] where `basis` is not what stands, or where a generation does not
    /// replace the active revision. [`StoreError::SigningFull`] and [`StoreError::WitnessFull`] past
    /// a limit. Each writes nothing.
    pub fn decide(
        &self,
        new: &NewDecision,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.decide_on(new, (None, &|| true), basis, now)
    }

    /// [`Self::decide`] where what the caller judged apart from the store has to stand, such as the
    /// age of its look. `is_good` runs in the transaction, so no wait for the turn of this write comes
    /// after it. It calls nothing of this store.
    ///
    /// # Errors
    ///
    /// Those of [`Self::decide`], and [`StoreError::SigningStale`] where `is_good` says no. Each
    /// writes nothing.
    pub fn decide_while(
        &self,
        new: &NewDecision,
        is_good: &dyn Fn() -> bool,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.decide_on(new, (None, is_good), basis, now)
    }

    /// [`Self::decide`] for a change of keys that rests on a fact of the store. The transaction of the
    /// decision reads that fact again, so a look that takes it back is before the decision, and then
    /// there is none, or after it.
    ///
    /// `is_good` says whether what the caller judged apart from the store still stands, such as the age
    /// of its look. It runs in the transaction, so no wait for the turn of this write comes after it.
    /// It calls nothing of this store.
    ///
    /// # Errors
    ///
    /// Those of [`Self::decide`]. [`StoreError::SigningStale`] where the fact or `is_good` does not
    /// stand any more, and [`StoreError::SigningRefused`] where it is about another apex or `new` is no change of
    /// keys. Each writes nothing.
    pub fn decide_resting(
        &self,
        new: &NewDecision,
        rests_on: RestsOn<'_>,
        is_good: &dyn Fn() -> bool,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.decide_on(new, (Some(rests_on), is_good), basis, now)
    }

    fn decide_on(
        &self,
        new: &NewDecision,
        (rests_on, is_good): (Option<RestsOn<'_>>, &dyn Fn() -> bool),
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        whole(new)?;
        for target in &new.targets {
            let is_cancel_of_zsk = match target.rollover {
                Some(TargetRollover::CancelZsk) => true,
                Some(TargetRollover::End { .. }) => false,
                Some(TargetRollover::Start | TargetRollover::StartZsk) | None => continue,
            };
            let refused = |problem| Err(refusal(&new.command, &target.apex, problem));
            let Some(RestsOn::Step(rests)) = rests_on else {
                return refused("the last step of a rollover rests on all that its judgment read");
            };
            // The parent names no ZSK, so such a wait is of the rollover of another key.
            if is_cancel_of_zsk && rests.waits.iter().any(|wait| wait.kind == WaitKind::Ds) {
                return refused("the cancel of a rollover of a ZSK rests on no wait for a DS");
            }
        }
        self.signing_write(length_of(new.targets.len()), |transaction| {
            stands(transaction, basis)?;
            if let Some(fact) = rests_on {
                fact.stands(transaction, new, basis)?;
            }
            if !is_good() {
                return Err(StoreError::SigningStale {
                    what: "look at the servers",
                });
            }
            if let DecisionKind::Generation { before, .. } = new.kind
                && basis.active != before
            {
                return Err(REVISION);
            }
            decided(transaction, new, basis, now)
        })
    }

    /// Settle the targets of the decision `command` at `apexes`, at `now`, in one transaction. For
    /// each one that is owed: the row of the witness takes the value of the target by the rule of a
    /// serve, "served signed" is set or taken away, the hold that the target names ends, and the
    /// target is done. Where nothing of the decision is left, it ends as applied in the same
    /// transaction. A target that is done or failed is not written again, so a second call changes
    /// nothing. The caller proved the source, the key file and the prepared file of each one.
    ///
    /// A target of a generation settles after its pointer moved. An unsigned zone that was never
    /// signed settles before that too, as its row moves first. A hold that a start wrote after the
    /// decision stays where the target has no permission to end it.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, or where the active revision
    /// is not the one of the phase of a target that is owed.
    /// [`StoreError::SigningConflict`] for a row that is neither the base nor the value of the
    /// target, and for a row, a hold or a fact that does not allow the move.
    /// [`StoreError::DecisionOfAnotherRestore`] for a decision from before the last restore, and
    /// [`StoreError::DecisionUnknown`] for a command or an apex that the store does not hold. Each
    /// writes nothing.
    pub fn settle(
        &self,
        command: &CommandId,
        apexes: &[Vec<u8>],
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<Settled, StoreError> {
        self.signing_write(length_of(apexes.len()), |transaction| {
            let head = executable(transaction, command, basis)?;
            let lost = history_lost(transaction)?;
            for apex in apexes {
                let target = target_there(transaction, command, apex)?;
                if target.state == TargetState::Owed {
                    let early = moves_before_pointer(&target.target) && is_before(&head, basis);
                    if !early && !is_after(&head, basis) {
                        return Err(REVISION);
                    }
                    settled(transaction, (command, &target.target), lost, now)?;
                }
            }
            ended_where_done(transaction, command, now)
        })
    }

    /// The target of the decision `command` at `apex` failed after the pointer moved, for `problem`:
    /// it is `failed`, and its row, its fact and its hold stay. The other targets stay as they are. A target
    /// that failed already stays as it is. `stood` says which key file of the zone is in place, for a
    /// signed target that changes it: with the one of after, the zone goes on with that one, or no
    /// renewal could sign it again.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a target that cannot fail alone
    /// ([`SigningTarget::can_fail_alone`]), for one that is done, for one with no `stood` that needs
    /// it, and for a decision with no pointer, which fails as a whole.
    /// [`StoreError::SigningStale`] while the pointer does not name the revision of the decision.
    /// The errors of [`SerialWitness::settle`] for the decision itself. Each writes nothing.
    pub fn fail_target(
        &self,
        command: &CommandId,
        apex: &[u8],
        (problem, stood): (&str, Option<KeyStood>),
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<Settled, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            let head = executable(transaction, command, basis)?;
            let target = target_there(transaction, command, apex)?;
            let refused = |why: &str| refusal(command, apex, why);
            if !matches!(head.kind, DecisionKind::Generation { .. }) {
                return Err(refused(
                    "the change moves no pointer, so it fails as a whole",
                ));
            }
            if !target.target.can_fail_alone() {
                return Err(refused(
                    "only a signed target or another key file can fail alone",
                ));
            }
            match target.state {
                TargetState::Done => return Err(refused("the target is done")),
                TargetState::Failed => {}
                TargetState::Owed if !is_after(&head, basis) => return Err(REVISION),
                TargetState::Owed => {
                    go_on_with_keys(transaction, command, Some(apex), |_| stood, now)?;
                    transaction
                        .execute(
                            "UPDATE signing_targets SET state = 'failed', problem = ?3
                             WHERE command = ?1 AND apex = ?2",
                            params![command.as_str(), apex, cut(problem)],
                        )
                        .map_err(|error| StoreError::failed("failing a target", &error))?;
                }
            }
            ended_where_done(transaction, command, now)
        })
    }

    /// The whole decision `command` failed for `problem`, before its pointer moved or with none:
    /// each owed target is `failed`, no cleanup is left, and the decision ends. The rows of the
    /// unsigned zones that moved before the pointer stay. A decision that ended stays as it is. `stood`
    /// has the key file in place of each signed target that changes it, as
    /// [`SerialWitness::fail_target`] takes it.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a decision with a target that settled or failed after its
    /// pointer, and for one that needs a `stood` that is not there. [`StoreError::SigningStale`] where the active revision is not the one that the
    /// decision replaces. The errors of [`SerialWitness::settle`] for the decision itself. Each
    /// writes nothing.
    pub fn fail_decision(
        &self,
        command: &CommandId,
        (problem, stood): (&str, &[(Vec<u8>, KeyStood)]),
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let stood: BTreeMap<&[u8], KeyStood> = stood
            .iter()
            .map(|(apex, stood)| (apex.as_slice(), *stood))
            .collect();
        self.signing_write(Length::Long, |transaction| {
            let head = executable(transaction, command, basis)?;
            if head.end.is_some() {
                return Ok(());
            }
            if read::passed_the_pointer(transaction, command)? {
                return Err(refusal(
                    command,
                    &[],
                    "a target of it settled or failed, so the change is made and cannot fail as a \
                     whole",
                ));
            }
            if !is_before(&head, basis) {
                return Err(REVISION);
            }
            go_on_with_keys(
                transaction,
                command,
                None,
                |apex| stood.get(apex).copied(),
                now,
            )?;
            drop_what_is_left(transaction, command)?;
            let failed = DecisionEnd {
                result: DecisionResult::Failed,
                at: now,
                problem: Some(cut(problem).to_owned()),
                made: None,
            };
            end(transaction, command, &failed)
        })
    }

    /// The cleanup of the end of signing of `apex` in the decision `command` is over, in the files and
    /// in their directories, as `debt` says. A key file that somebody changed is not the one of the
    /// record, so the caller leaves it and says why. A cleanup that is over keeps its first end.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a target that is owed or ends no signing, for a key file with
    /// another identity than the one of the record, for an end that the record does not have, and for
    /// a key file that stays with no reason. The errors of [`SerialWitness::settle`] for the decision
    /// itself. Each writes nothing.
    pub fn clean(
        &self,
        command: &CommandId,
        apex: &[u8],
        debt: &DebtEnd,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<Settled, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            executable(transaction, command, basis)?;
            let StoredTarget {
                target,
                state,
                cleanup,
                ..
            } = target_there(transaction, command, apex)?;
            let refused = |why: &str| Err(refusal(command, apex, why));
            if state == TargetState::Owed {
                return refused("the target is owed, and its files go after its row");
            }
            match cleanup {
                Cleanup::None => return refused("the target has no cleanup"),
                Cleanup::Done | Cleanup::Missing | Cleanup::Stays => {
                    return ended_where_done(transaction, command, now);
                }
                Cleanup::Left => {}
            }
            let retires = target.retired_name.is_some();
            let noted = target.key_note.as_deref();
            let (cleanup, note) = match debt {
                DebtEnd::Retired(found) if retires && Some(*found) == target.key_before => {
                    (Cleanup::Done, None)
                }
                DebtEnd::Retired(_) => {
                    return refused("the key file is not the one of the record");
                }
                DebtEnd::NoFile if !retires && noted.is_none() => (Cleanup::Done, None),
                DebtEnd::NoFile => return refused("the record names a key file"),
                DebtEnd::Missing if retires => (Cleanup::Missing, None),
                DebtEnd::Missing => return refused("the record names no key file to retire"),
                DebtEnd::Stays(why) => match noted.unwrap_or(cut_to(why, MAX_KEY_NOTE)) {
                    "" => return refused("nothing says why the key file stays"),
                    why => (Cleanup::Stays, Some(why)),
                },
            };
            transaction
                .execute(
                    "UPDATE signing_targets SET cleanup = ?3, key_note = ?4
                     WHERE command = ?1 AND apex = ?2",
                    params![command.as_str(), apex, cleanup.word(), note],
                )
                .map_err(|error| StoreError::failed("ending a cleanup", &error))?;
            ended_where_done(transaction, command, now)
        })
    }

    /// The key file that stays by the record of `apex` in the decision `command` was `key`. A record that
    /// names a key file already keeps its own.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands. It writes nothing then.
    pub fn name_key(
        &self,
        command: &CommandId,
        apex: &[u8],
        key: [u8; 32],
        basis: &SigningBasis,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            stands(transaction, basis)?;
            transaction
                .execute(
                    "UPDATE signing_targets SET key_before = ?3
                     WHERE command = ?1 AND apex = ?2 AND cleanup = 'stays' AND key_before IS NULL",
                    params![command.as_str(), apex, key],
                )
                .map(drop)
                .map_err(|error| StoreError::failed("naming a key file that stays", &error))
        })
    }

    /// The journal of the zone at `apex` holds other frames than those of the decision `command`, so
    /// the target that ends its signing comes to `new`. The base, the permission, the hold, the key
    /// file and the cleanup stay. Nothing of the zone moves.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a target that does not end the signing of a zone that serves
    /// an unsigned version after it, for one that is not owed, for a decision with no pointer, and for
    /// a version that the rows of the store do not allow. [`StoreError::SigningStale`] while the
    /// pointer does not name the revision of the decision. [`StoreError::SigningFull`] past a limit.
    /// The errors of [`SerialWitness::settle`] for the decision itself. Each writes nothing.
    pub fn change_frames(
        &self,
        command: &CommandId,
        apex: &[u8],
        new: NewSource,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            let head = executable(transaction, command, basis)?;
            let stored_target = target_there(transaction, command, apex)?;
            let refused = |why: &str| Err(refusal(command, apex, why));
            if !matches!(head.kind, DecisionKind::Generation { .. }) {
                return refused("the change moves no pointer, so it has no frames");
            }
            if stored_target.state != TargetState::Owed {
                return refused("the target is not owed");
            }
            let old = stored_target.target;
            if !matches!(old.row, TargetRow::Unsigned(_)) || old.fact != SignedFact::End {
                return refused(
                    "only a zone that serves unsigned after its signing gets other frames",
                );
            }
            if !is_after(&head, basis) {
                return Err(REVISION);
            }
            let target = SigningTarget {
                row: TargetRow::Unsigned(new.row),
                source: Some(new.source),
                frames: new.frames,
                end: Some(new.end),
                ..old
            };
            if let Err(problem) = parts_fit(head.kind, &target) {
                return refused(problem);
            }
            let row = stored(transaction, apex)?;
            // A writer can have put the version of the target into the row since the decision.
            if !row_fits(&target, row.as_ref()) {
                return refused("the row of the witness is neither the base nor the version");
            }
            allowed(transaction, &target, row, history_lost(transaction)?, now)
                .map_err(|problem| problem.of(command, apex, refusal))?;
            let (octets, checksum) = frames_of(&target);
            transaction
                .execute(
                    "UPDATE signing_targets SET serial = ?3, digest = ?4, digest_version = ?5,
                         max_expire = ?6, source = ?7, journal = ?8, first_sequence = ?9,
                         frames = ?10, frame_checksum = ?11, end_sequence = ?12, end_checksum = ?13
                     WHERE command = ?1 AND apex = ?2",
                    params![
                        command.as_str(),
                        apex,
                        new.row.serial.value(),
                        new.row.digest,
                        new.row.digest_version,
                        new.row.expire,
                        new.source,
                        new.end.journal,
                        first_of(&target),
                        octets,
                        checksum,
                        signed(new.end.sequence),
                        new.end.checksum,
                    ],
                )
                .map_err(|error| StoreError::failed("changing the frames of a target", &error))?;
            within_limits(transaction)
        })
    }

    /// Delete the decision `command`, whose result the ledger or the audit row holds now. A receipt
    /// runs nothing, so one from before the last restore goes too. A command that the store does
    /// not hold is gone already.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningRefused`] for a decision that is open, and [`StoreError::SigningStale`]
    /// where `basis` is not what stands: a restore can bring another ledger, which needs the
    /// receipt.
    pub fn forget_decision(
        &self,
        command: &CommandId,
        basis: &SigningBasis,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            stands(transaction, basis)?;
            match read::head(transaction, command)? {
                None => return Ok(()),
                Some(head) if head.end.is_none() => {
                    return Err(refusal(command, &[], "the decision is open"));
                }
                Some(_) => {}
            }
            transaction
                .execute(
                    "DELETE FROM signing_decisions WHERE command = ?1",
                    [command.as_str()],
                )
                .map(drop)
                .map_err(|error| StoreError::failed("deleting a decision", &error))
        })
    }

    /// Run `body`, a write of the signing, as one write of `length`. It spends the seams of a failed
    /// write, counts a write that fails, and sets the gauge of the rows.
    pub(super) fn signing_write<T>(
        &self,
        length: Length,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let fail = hooks::fails_next_write(&self.hooks);
        let written = self.queued(length, |transaction| {
            let done = body(transaction)?;
            let rows = witness_rows(transaction)?;
            hooks::commit_fails(fail)?;
            Ok((done, rows))
        });
        let written = written.and_then(|(done, rows)| {
            set_rows(rows);
            match hooks::fails_after_commit(&self.hooks) {
                true => Err(StoreError::Unwritten {
                    operation: "syncing the serial witness",
                    problem: String::from("the test seam failed this write after its commit"),
                }),
                false => Ok(done),
            }
        });
        counted(written)
    }
}

/// A write of one zone is short. One of several is a write of the zones of a whole set.
pub(super) fn length_of(zones: usize) -> Length {
    match zones {
        0 | 1 => Length::Short,
        _ => Length::Long,
    }
}

pub(super) fn refusal(command: &CommandId, apex: &[u8], problem: &str) -> StoreError {
    StoreError::SigningRefused {
        command: command.to_string(),
        apex: apex_text(apex).unwrap_or_default(),
        problem: problem.to_owned(),
    }
}

/// The active revision is not the one of the phase that a write needs.
pub(super) const REVISION: StoreError = StoreError::SigningStale {
    what: "active revision",
};

/// Refuse a write that was planned with another restore or another loss than the ones that stand.
pub(super) fn stands(connection: &Connection, basis: &SigningBasis) -> Result<(), StoreError> {
    let (restore, lost) = read::store_row(connection)?;
    if restore != basis.restore {
        return Err(StoreError::SigningStale {
            what: "last restore",
        });
    }
    match lost == basis.lost {
        true => Ok(()),
        false => Err(StoreError::SigningStale {
            what: "loss of the facts",
        }),
    }
}

/// Whether the change of `head` can still not be made: its pointer did not move, or it has none.
fn is_before(head: &DecisionHead, basis: &SigningBasis) -> bool {
    match head.kind {
        DecisionKind::Generation { before, .. } => basis.active == before,
        _ => true,
    }
}

/// Whether the pointer of `head` moved, or it has none.
fn is_after(head: &DecisionHead, basis: &SigningBasis) -> bool {
    match head.kind {
        DecisionKind::Generation { revision, .. } => basis.active == Some(revision),
        _ => true,
    }
}

/// Whether the row of `target` moves before the pointer: a zone that is unsigned before and after.
fn moves_before_pointer(target: &SigningTarget) -> bool {
    matches!(target.row, TargetRow::Unsigned(_)) && target.fact == SignedFact::Keep
}

/// The checks of `new` that need no store: its targets, each once, and the parts of each.
fn whole(new: &NewDecision) -> Result<(), StoreError> {
    let refused = |apex: &[u8], problem: &str| Err(refusal(&new.command, apex, problem));
    if new.targets.is_empty() {
        return refused(&[], "a decision has a target");
    }
    if new.kind == DecisionKind::Release {
        return refused(&[], "the end of a hold is one transaction, and no decision");
    }
    if new.kind == DecisionKind::Said {
        return refused(
            &[],
            "what a person says is one transaction, and no decision",
        );
    }
    if let DecisionKind::Generation { revision, before } = new.kind {
        if [Some(revision), before]
            .into_iter()
            .flatten()
            .any(|revision| i64::try_from(revision).is_err())
        {
            return refused(&[], "a revision past the largest one");
        }
        if before == Some(revision) {
            return refused(&[], "a generation that replaces itself");
        }
        // Such a decision would end before its pointer moves.
        if new.targets.iter().all(moves_before_pointer) {
            return refused(&[], "a generation with no zone that is or was signed");
        }
    }
    // One that settled in part could not fail as a whole, and has no pointer to fail alone after.
    if new.kind == DecisionKind::Keys && new.targets.len() > 1 {
        return refused(&[], "a change of keys is about one zone");
    }
    // A command has one audit row, and that row names one apex. A generation touches other zones too.
    if new.kind == DecisionKind::Leave
        && new.targets.len() > 1
        && (new.targets.iter()).any(|target| {
            target
                .permission
                .as_ref()
                .is_some_and(|by| by.audit().is_some())
        })
    {
        return refused(&[], "an end of signing by an override is about one zone");
    }
    let mut apexes = BTreeSet::new();
    let mut octets = 0_usize;
    for target in &new.targets {
        let apex = target.apex.as_slice();
        if apex_text(apex).is_none() {
            return refused(apex, "the apex is no name in lowercased wire form");
        }
        if !apexes.insert(apex) {
            return refused(apex, "the apex has two targets");
        }
        if let Err(problem) = parts_fit(new.kind, target) {
            return refused(apex, problem);
        }
        octets = octets.saturating_add(frame_octets(target));
    }
    if octets > MAX_ALL_FRAMES {
        return Err(StoreError::SigningFull {
            what: "octets of frames",
            count: octets,
            limit: MAX_ALL_FRAMES,
        });
    }
    Ok(())
}

/// An end of signing that the guard asks a reason for.
pub(super) const NO_PERMISSION: &str =
    "the end of signing of an apex that is held or served signed has a permission";

/// Whether the parts of `target` hold together in a decision of `kind`: also for the read of a target
/// that is owed.
pub(super) fn parts_fit(kind: DecisionKind, target: &SigningTarget) -> Result<(), &'static str> {
    match target.row {
        TargetRow::Signed(_) if target.fact != SignedFact::Set || target.key_after.is_none() => {
            return Err("a signed target sets \"served signed\" and names its key file");
        }
        TargetRow::Unsigned(_) | TargetRow::Stays if target.fact == SignedFact::Set => {
            return Err("only a signed target sets \"served signed\"");
        }
        _ => {}
    }
    if matches!(target.row, TargetRow::Signed(_)) && target.source.is_none() {
        return Err("a signed target names the digest of its source");
    }
    if target.is_key_alone() && kind != DecisionKind::Keys {
        return Err("only a change of keys brings a key file alone");
    }
    if target.ends_hold.is_some() && target.fact != SignedFact::End {
        return Err("a hold ends with the end of signing alone");
    }
    if target.ends_hold.is_some() && target.permission.is_none() {
        return Err(NO_PERMISSION);
    }
    if kind == DecisionKind::Keys
        && (target.fact == SignedFact::End || matches!(target.row, TargetRow::Unsigned(_)))
    {
        return Err("a change of keys ends no signing");
    }
    // The walk moves no key file of an unsigned row, and an end of signing brings no other one.
    let is_replaced = target.key_after.is_some() && target.key_after != target.key_before;
    let can_retire = target.key_before.is_some()
        && match target.fact {
            SignedFact::End => !is_replaced,
            _ => is_replaced && !matches!(target.row, TargetRow::Unsigned(_)),
        };
    if target.retired_name.is_some() && !can_retire {
        return Err(
            "only an end of signing or another key file retires a key file, and the target names \
             the file that goes",
        );
    }
    if kind == DecisionKind::Leave
        && (target.row != TargetRow::Stays
            || target.fact != SignedFact::End
            || target.frames.is_some())
    {
        return Err("a zone that is unsigned or gone keeps its row and its source");
    }
    if target.zone_id.is_none() {
        if kind != DecisionKind::Leave {
            return Err("only an end of signing that moves no row can have no zone");
        }
        if target.source.is_some()
            || target.key_before.is_some()
            || target.key_after.is_some()
            || target.key_note.is_some()
        {
            return Err("a target with no zone has no source and no key file");
        }
    }
    let is_step = kind == DecisionKind::Keys && target.fact == SignedFact::Set && is_replaced;
    if target.rollover.is_some() && !is_step {
        return Err(
            "only a change of keys that signs the zone with another key file is a step of a \
                    rollover",
        );
    }
    if target.key_note.is_some()
        && (target.fact != SignedFact::End || target.retired_name.is_some())
    {
        return Err("only an end of signing that retires no key file says why the key file stays");
    }
    let long = |text: &Option<String>, most: usize| {
        text.as_ref()
            .is_some_and(|text| text.is_empty() || text.len() > most)
    };
    let evidence = target.permission.as_ref().and_then(Permission::evidence);
    if long(&target.zone_id, MAX_ZONE_ID)
        || long(&target.retired_name, MAX_RETIRED_NAME)
        || long(&target.key_note, MAX_KEY_NOTE)
        || evidence.is_some_and(|evidence| evidence.text.len() > MAX_EVIDENCE)
    {
        return Err("a text is empty or past its limit");
    }
    if let Some(end) = &target.end {
        if i64::try_from(end.sequence).is_err() {
            return Err("a sequence past the largest one");
        }
        if target.source.is_none() {
            return Err("a target with no source has no journal");
        }
        let is_past = |frames: &Frames| {
            frames.journal == end.journal && frames.first_sequence <= end.sequence
        };
        if !target.frames.as_ref().is_none_or(is_past) {
            return Err("the frames are of another journal than their end, or after it");
        }
    }
    match &target.frames {
        Some(Frames { first_sequence, .. }) if i64::try_from(*first_sequence).is_err() => {
            Err("a sequence past the largest one")
        }
        Some(Frames {
            what: FramesOf::Octets(octets),
            ..
        }) if octets.is_empty() || octets.len() > MAX_FRAMES => {
            Err("the frames are empty or past their limit")
        }
        _ => Ok(()),
    }
}

/// The statements of [`SerialWitness::decide`].
fn decided(
    transaction: &Transaction<'_>,
    new: &NewDecision,
    basis: &SigningBasis,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let whole = |problem: &str| Err(refusal(&new.command, &[], problem));
    if basis.lost.is_some() {
        return whole("the facts of the signing are lost, and a start holds each zone first");
    }
    // The pointer names one revision, so a second generation could never get past the first.
    if matches!(new.kind, DecisionKind::Generation { .. }) && read::owes_generation(transaction)? {
        return whole("another generation is not settled");
    }
    if read::head(transaction, &new.command)?.is_some() {
        return whole("the store holds a decision of this command already");
    }
    let lost = history_lost(transaction)?;
    insert_head(
        transaction,
        &DecisionHead {
            command: new.command.clone(),
            kind: new.kind,
            restore: basis.restore,
            decided_at: now,
            end: None,
        },
        None,
    )?;
    let leaves = new.kind == DecisionKind::Leave;
    for target in &new.targets {
        let old = stored(transaction, &target.apex)?;
        if base_of(old.as_ref()) != target.base {
            return Err(refusal(
                &new.command,
                &target.apex,
                "the row of the witness is not the base of the target",
            ));
        }
        if target.ends_hold.is_none()
            && (target.row, target.fact) != (TargetRow::Stays, SignedFact::Keep)
            && read::hold(transaction, &target.apex)?.is_some()
        {
            return Err(refusal(
                &new.command,
                &target.apex,
                "the apex is held, and the target does not end the hold",
            ));
        }
        if target.is_key_alone()
            && (read::hold(transaction, &target.apex)?.is_some()
                || read::served_signed_with(transaction, &target.apex)?.is_some())
        {
            return Err(refusal(
                &new.command,
                &target.apex,
                "the name is signed or held, and a key file comes there with its source alone",
            ));
        }
        // The settle writes the step where another key file comes. With no key file to replace, or with
        // the new one there already, the step would be lost with no word.
        if target.rollover.is_some()
            && (target.key_before.is_none()
                || read::served_signed_with(transaction, &target.apex)? != Some(target.key_before))
        {
            return Err(refusal(
                &new.command,
                &target.apex,
                "a step of a rollover replaces the key file that the zone is served signed with",
            ));
        }
        allowed(transaction, target, old, lost, now)
            .map_err(|problem| problem.of(&new.command, &target.apex, refusal))?;
        if is_owed(transaction, &target.apex)? {
            return Err(refusal(
                &new.command,
                &target.apex,
                "another open decision owes a target of the apex",
            ));
        }
        let stored = StoredTarget {
            target: target.clone(),
            state: TargetState::Owed,
            cleanup: match target.fact {
                SignedFact::End if target.zone_id.is_some() => Cleanup::Left,
                SignedFact::End | SignedFact::Keep | SignedFact::Set => Cleanup::None,
            },
            problem: None,
        };
        insert_target(transaction, new.command.as_str(), &stored)?;
    }
    within_limits(transaction)?;
    if leaves {
        for target in &new.targets {
            settled(transaction, (&new.command, target), lost, now)?;
        }
        ended_where_done(transaction, &new.command, now)?;
    }
    Ok(())
}

/// The limits of the tables after a decision went in, the rows that its targets will add included.
pub(super) fn within_limits(connection: &Connection) -> Result<(), StoreError> {
    let count = |what: &'static str, limit: usize, select: &str| {
        let count: i64 = connection
            .query_row(select, [], |row| row.get(0))
            .map_err(|error| StoreError::failed("counting the tables of the signing", &error))?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        match count > limit {
            true => Err(StoreError::SigningFull { what, count, limit }),
            false => Ok(()),
        }
    };
    count(
        "decisions",
        MAX_DECISIONS,
        "SELECT COUNT(*) FROM signing_decisions",
    )?;
    count(
        "targets",
        MAX_TARGETS,
        "SELECT COUNT(*) FROM signing_targets",
    )?;
    count(
        "octets of frames",
        MAX_ALL_FRAMES,
        "SELECT COALESCE(SUM(length(frames)), 0) FROM signing_targets",
    )?;
    count(
        "apexes served signed",
        MAX_SIGNED_ROWS,
        "SELECT (SELECT COUNT(*) FROM served_signed) + (SELECT COUNT(*) FROM signing_targets AS t
             WHERE t.state = 'owed' AND t.fact = 'set'
             AND NOT EXISTS (SELECT 1 FROM served_signed AS s WHERE s.apex = t.apex))",
    )?;
    let rows = witness_rows(connection)?.saturating_add(reserved_rows(connection)?);
    match rows > MAX_WITNESS_ROWS {
        true => Err(StoreError::WitnessFull {
            rows,
            limit: MAX_WITNESS_ROWS,
        }),
        false => Ok(()),
    }
}

/// How many rows the owed targets will add to the witness. Each write that adds a row counts them,
/// so no other write takes the place of a target that is decided.
// The first condition is that of the index of the targets that are open, so SQLite uses it.
pub(in crate::witness) fn reserved_rows(connection: &Connection) -> Result<usize, StoreError> {
    connection
        .query_row(
            "SELECT COUNT(*) FROM signing_targets AS t
             WHERE (t.state = 'owed' OR t.cleanup = 'left')
             AND t.state = 'owed' AND t.row <> 'stays'
             AND NOT EXISTS (SELECT 1 FROM witness AS w WHERE w.apex = t.apex)",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|rows| usize::try_from(rows).unwrap_or(usize::MAX))
        .map_err(|error| StoreError::failed("counting the rows that are owed", &error))
}

fn witness_rows(connection: &Connection) -> Result<usize, StoreError> {
    connection
        .query_row("SELECT COUNT(*) FROM witness", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|rows| usize::try_from(rows).unwrap_or(usize::MAX))
        .map_err(|error| StoreError::failed("counting the witness", &error))
}

/// Why a target does not fit the rows of the store.
enum Unfit {
    Problem(&'static str),
    Store(StoreError),
}

impl Unfit {
    /// The error of the target at `apex` of `command`, with `named` for a problem of the target.
    fn of(
        self,
        command: &CommandId,
        apex: &[u8],
        named: fn(&CommandId, &[u8], &str) -> StoreError,
    ) -> StoreError {
        match self {
            Self::Problem(problem) => named(command, apex, problem),
            Self::Store(error) => error,
        }
    }
}

impl From<StoreError> for Unfit {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The row that `target` writes over `old` at `now`, or `None` where the row stays, where the hold,
/// the fact and the rule of a serve allow it. The caller compared the base.
fn allowed(
    connection: &Connection,
    target: &SigningTarget,
    old: Option<WitnessRow>,
    lost: bool,
    now: UnixSeconds,
) -> Result<Option<WitnessRow>, Unfit> {
    let hold = read::hold(connection, &target.apex)?;
    match (&hold, target.ends_hold) {
        (Some(hold), Some(restore)) if hold.restore == restore => {}
        // A decision about a held apex ends the hold or keeps the row. So this is a hold of a
        // start after the decision, and it stays. Only a signed version cannot go past it, and
        // such a target can fail.
        (Some(_), None) if !matches!(target.row, TargetRow::Signed(_)) => {}
        (None, None) => {}
        (Some(_), None) => {
            return Err(Unfit::Problem(
                "the apex is held, and no signed version ends that",
            ));
        }
        (_, Some(_)) => {
            return Err(Unfit::Problem(
                "the target ends a hold of another restore than the one that stands",
            ));
        }
    }
    let is_served_signed = read::is_served_signed(connection, &target.apex)?;
    if moves_before_pointer(target) && is_served_signed {
        return Err(Unfit::Problem(
            "the apex is served signed, and an unsigned version does not end that",
        ));
    }
    if target.fact == SignedFact::End && is_served_signed && target.permission.is_none() {
        return Err(Unfit::Problem(NO_PERMISSION));
    }
    let Some(new) = target.row.new_row() else {
        return Ok(None);
    };
    let old = old.map(inside_bound).transpose()?;
    let row = moved(
        old.as_ref(),
        (&target.apex, target.zone_id.as_deref()),
        new,
        now,
    );
    serve_allows(old.as_ref(), &row, lost).map_err(Unfit::Problem)?;
    Ok(Some(row))
}

/// The row of `apex` that the zone `zone_id` serves with the value `new` after `old`.
pub(super) fn moved(
    old: Option<&WitnessRow>,
    (apex, zone_id): (&[u8], Option<&str>),
    new: NewRow,
    now: UnixSeconds,
) -> WitnessRow {
    WitnessRow {
        apex: apex.to_vec(),
        first: old.map_or(new.serial, |old| old.first),
        serial: new.serial,
        digest: Some(new.digest),
        digest_version: new.digest_version,
        state: WitnessState::Served,
        zone_id: zone_id.map(str::to_owned),
        served_at: now,
        max_expire: Some(new.expire),
        spent_at: None,
    }
}

/// Settle the owed `target` of `command`: see [`SerialWitness::settle`].
fn settled(
    transaction: &Transaction<'_>,
    (command, target): (&CommandId, &SigningTarget),
    lost: bool,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let conflict = |command: &CommandId, apex: &[u8], problem: &str| StoreError::SigningConflict {
        command: command.to_string(),
        apex: apex_text(apex).unwrap_or_default(),
        problem: problem.to_owned(),
    };
    let old = stored(transaction, &target.apex)?;
    if !row_fits(target, old.as_ref()) {
        return Err(conflict(
            command,
            &target.apex,
            "the row of the witness is neither the base nor the value of the target",
        ));
    }
    let row = allowed(transaction, target, old, lost, now)
        .map_err(|problem| problem.of(command, &target.apex, conflict))?;
    if let Some(row) = row {
        apply(transaction, &WitnessWrite::Serve(row), lost)?;
    }
    let done = |result: rusqlite::Result<usize>| {
        result
            .map(drop)
            .map_err(|error| StoreError::failed("settling a target", &error))
    };
    match target.fact {
        SignedFact::Keep => {}
        SignedFact::Set => {
            // `parts_fit` gives each target that sets the fact a signed row.
            let new = target.row.new_row().ok_or_else(|| {
                conflict(
                    command,
                    &target.apex,
                    "a target with no version sets \"served signed\"",
                )
            })?;
            let signed = (target.key_after, new.serial);
            in_use::committed(transaction, &target.apex, signed, target.rollover, now)?;
        }
        SignedFact::End => {
            done(transaction.execute(
                "DELETE FROM served_signed WHERE apex = ?1",
                params![target.apex],
            ))?;
            // The parent has no DS for a zone that ends its signing, so its history is over, and so is
            // each step of a rollover. A later start of signing begins its own.
            rollovers::step_ended(transaction, &target.apex)?;
            for delete in [
                "DELETE FROM signing_parent WHERE apex = ?1",
                "DELETE FROM signing_servers WHERE apex = ?1",
                "DELETE FROM signing_lists WHERE apex = ?1",
            ] {
                done(transaction.execute(delete, params![target.apex]))?;
            }
        }
    }
    if target.ends_hold.is_some() {
        done(transaction.execute(
            "DELETE FROM signing_holds WHERE apex = ?1",
            params![target.apex],
        ))?;
    }
    done(transaction.execute(
        "UPDATE signing_targets SET state = 'done' WHERE command = ?1 AND apex = ?2",
        params![command.as_str(), target.apex],
    ))
}

/// Whether `row`, the one that stands, is the base of `target` or has its value already. A zone that
/// gets a key file alone takes updates meanwhile, so each row fits there.
fn row_fits(target: &SigningTarget, row: Option<&WitnessRow>) -> bool {
    target.is_key_alone() || is_base_or_new(row, target.base, target.row.new_row())
}

/// Whether `row`, the one that stands, is `base` or has the value `new` already.
pub(super) fn is_base_or_new(
    row: Option<&WitnessRow>,
    base: Option<BaseRow>,
    new: Option<NewRow>,
) -> bool {
    let stands = base_of(row);
    let value = new.map(|new| BaseRow {
        serial: new.serial,
        digest: Some(new.digest),
        digest_version: new.digest_version,
    });
    stands == base || (value.is_some() && stands == value)
}

/// The value of a row of the witness, as a target names it.
fn base_of(row: Option<&WitnessRow>) -> Option<BaseRow> {
    row.map(|row| BaseRow {
        serial: row.serial,
        digest: row.digest,
        digest_version: row.digest_version,
    })
}

pub(super) fn history_lost(connection: &Connection) -> Result<bool, StoreError> {
    read_file(connection)?
        .map(|file| file.history_lost.is_some())
        .ok_or_else(|| StoreError::unreadable("store", "1", "no row"))
}

/// The head of the decision `command`, which a write is about to carry out: `basis` is what stands,
/// and the decision is there and of the last restore.
fn executable(
    connection: &Connection,
    command: &CommandId,
    basis: &SigningBasis,
) -> Result<DecisionHead, StoreError> {
    stands(connection, basis)?;
    let head = read::head(connection, command)?.ok_or_else(|| StoreError::DecisionUnknown {
        command: command.to_string(),
    })?;
    match head.restore == basis.restore {
        true => Ok(head),
        false => Err(StoreError::DecisionOfAnotherRestore {
            command: command.to_string(),
        }),
    }
}

fn target_there(
    connection: &Connection,
    command: &CommandId,
    apex: &[u8],
) -> Result<StoredTarget, StoreError> {
    read::target(connection, command, apex)?
        .ok_or_else(|| refusal(command, apex, "the decision has no target of the apex"))
}

/// Whether any target or cleanup is left. A batch of the witness asks it once, so a store with no
/// open decision costs no look at each row.
pub(in crate::witness) fn owes(connection: &Connection) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_targets WHERE state = 'owed' OR cleanup = 'left')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the targets", &error))
}

fn owed_error(command: String, apex: &[u8]) -> StoreError {
    StoreError::SigningOwed {
        command,
        apex: apex_text(apex).unwrap_or_default(),
    }
}

/// Refuse an audited command on the row of an apex that is owed. It could leave a target that can
/// neither settle nor fail.
pub(in crate::witness) fn not_owed(connection: &Connection, apex: &[u8]) -> Result<(), StoreError> {
    match read::owed(connection, apex)? {
        Some((command, _)) => Err(owed_error(command, apex)),
        None => Ok(()),
    }
}

/// Refuse the write that a writer just made on the row of `apex` where the target that is owed there
/// can not settle over it: another value, or a fence, which no serve lifts.
pub(in crate::witness) fn still_settles(
    transaction: &Transaction<'_>,
    apex: &[u8],
) -> Result<(), StoreError> {
    let Some((command, owed)) = read::owed(transaction, apex)? else {
        return Ok(());
    };
    let row = stored(transaction, apex)?;
    let is_fenced = owed.target.row != TargetRow::Stays
        && row
            .as_ref()
            .is_some_and(|row| row.state == WitnessState::Fenced);
    match is_fenced || !row_fits(&owed.target, row.as_ref()) {
        true => Err(owed_error(command, apex)),
        false => Ok(()),
    }
}

/// Whether an open decision owes a target or a cleanup of `apex`.
pub(super) fn is_owed(connection: &Connection, apex: &[u8]) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_targets
                 WHERE apex = ?1 AND (state = 'owed' OR cleanup = 'left'))",
            [apex],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the targets", &error))
}

/// End `command` as applied at `now` where nothing of it is left and it is open.
fn ended_where_done(
    transaction: &Transaction<'_>,
    command: &CommandId,
    now: UnixSeconds,
) -> Result<Settled, StoreError> {
    let (owed, left): (i64, i64) = transaction
        .query_row(
            "SELECT COALESCE(SUM(state = 'owed'), 0), COALESCE(SUM(cleanup = 'left'), 0)
             FROM signing_targets WHERE command = ?1",
            [command.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| StoreError::failed("reading the targets", &error))?;
    let count = |rows: i64| usize::try_from(rows).unwrap_or(usize::MAX);
    let settled = Settled {
        owed: count(owed),
        left: count(left),
    };
    if settled.is_ended() {
        let applied = DecisionEnd {
            result: DecisionResult::Applied,
            at: now,
            problem: None,
            made: None,
        };
        end(transaction, command, &applied)?;
    }
    Ok(settled)
}

/// End `command` as `end` says. A decision that ended keeps its first end.
pub(super) fn end(
    transaction: &Transaction<'_>,
    command: &CommandId,
    end: &DecisionEnd,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "UPDATE signing_decisions SET result = ?2, problem = ?3, ended_at = ?4, made = ?5
             WHERE command = ?1 AND result IS NULL",
            params![
                command.as_str(),
                end.result.word(),
                end.problem,
                end.at.value(),
                end.made,
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("ending a decision", &error))
}

/// Name the key file with which each zone goes on whose change of keys in `command` fails, or that of
/// `only`. A zone that is served signed is signed again only with the key file that its row names. A
/// target whose row stays changes no key of a served version. `stood` gives the file in place.
fn go_on_with_keys(
    transaction: &Transaction<'_>,
    command: &CommandId,
    only: Option<&[u8]>,
    stood: impl Fn(&[u8]) -> Option<KeyStood>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    for changed in read::changed_keys(transaction, command, only)? {
        match stood(&changed.apex) {
            // The row names the file of before already.
            Some(KeyStood::NotAfter) => {}
            Some(KeyStood::After) => in_use::replaced_alone(transaction, &changed, now)?,
            None => {
                return Err(refusal(
                    command,
                    &changed.apex,
                    "nothing says which key file of the zone is in place",
                ));
            }
        }
    }
    Ok(())
}

/// Take away all that is left of `command`: each owed target is failed, and no cleanup is left. The key
/// file of a signing that ended stays then, for the reason that it has or for [`super::CLEANUP_CANCELLED`]: its
/// record is all that says that nothing signs with it again.
pub(super) fn drop_what_is_left(
    transaction: &Transaction<'_>,
    command: &CommandId,
) -> Result<(), StoreError> {
    transaction
        .execute(
            &format!(
                "UPDATE signing_targets SET
                     state = CASE state WHEN 'owed' THEN 'failed' ELSE state END,
                     cleanup = {CLEANUP_OVER}, key_note = {KEY_NOTE_OVER}
                 WHERE command = ?1 AND (state = 'owed' OR cleanup = 'left')"
            ),
            [command.as_str()],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("failing the targets of a decision", &error))
}

/// `number` as SQLite holds it. The caller held it to the range.
fn signed(number: u64) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

/// Write `head` with the end `end`: `None` for an open decision.
pub(super) fn insert_head(
    transaction: &Transaction<'_>,
    head: &DecisionHead,
    end: Option<&DecisionEnd>,
) -> Result<(), StoreError> {
    let (revision, before) = match head.kind {
        DecisionKind::Generation { revision, before } => (Some(revision), before),
        _ => (None, None),
    };
    transaction
        .execute(
            "INSERT INTO signing_decisions
                 (command, kind, restore_id, revision, revision_before, decided_at,
                  result, problem, ended_at, made)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                head.command.as_str(),
                head.kind.word(),
                head.restore.map(super::RestoreId::octets),
                revision.map(signed),
                before.map(signed),
                head.decided_at.value(),
                end.map(|end| end.result.word()),
                end.and_then(|end| end.problem.as_deref()),
                end.map(|end| end.at.value()),
                end.and_then(|end| end.made),
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("writing a decision", &error))
}

/// The octets of the frames of `target`, and their checksum. One of the two is there at most.
fn frames_of(target: &SigningTarget) -> (Option<&Vec<u8>>, Option<&[u8; 32]>) {
    match target.frames.as_ref().map(|frames| &frames.what) {
        Some(FramesOf::Octets(octets)) => (Some(octets), None),
        Some(FramesOf::Checksum(checksum)) => (None, Some(checksum)),
        None => (None, None),
    }
}

/// The sequence of the first frame of `target`.
fn first_of(target: &SigningTarget) -> Option<i64> {
    let frames = target.frames.as_ref();
    frames.map(|frames| signed(frames.first_sequence))
}

/// Write `stored` as a target of `command`.
pub(super) fn insert_target(
    transaction: &Transaction<'_>,
    command: &str,
    stored: &StoredTarget,
) -> Result<(), StoreError> {
    let target = &stored.target;
    let new = target.row.new_row();
    let (octets, checksum) = frames_of(target);
    let permission = target.permission.as_ref();
    let evidence = permission.and_then(Permission::evidence);
    let journal = target.frames.as_ref().map(|frames| frames.journal);
    transaction
        .prepare_cached(&format!(
            "INSERT INTO signing_targets ({})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33,
                     ?34)",
            read::TARGETS
        ))
        .and_then(|mut statement| {
            statement.execute(params![
                command,
                target.apex,
                apex_text(&target.apex).unwrap_or_default(),
                target.zone_id,
                target.base.map(|base| base.serial.value()),
                target.base.and_then(|base| base.digest),
                target.base.map(|base| base.digest_version),
                target.row.word(),
                new.map(|new| new.serial.value()),
                new.map(|new| new.digest),
                new.map(|new| new.digest_version),
                new.map(|new| new.expire),
                target.fact.word(),
                target.ends_hold.is_some(),
                target.ends_hold.flatten().map(super::RestoreId::octets),
                target.source,
                target.key_before,
                target.key_after,
                journal.or(target.end.map(|end| end.journal)),
                first_of(target),
                octets,
                checksum,
                evidence.map(|evidence| &evidence.text),
                evidence.map(|evidence| evidence.at.value()),
                permission.and_then(Permission::audit),
                target.retired_name,
                stored.cleanup.word(),
                stored.state.word(),
                stored.problem,
                target.key_note,
                target.end.map(|end| signed(end.sequence)),
                target.end.map(|end| end.checksum),
                target.rollover.map(TargetRollover::word),
                target.rollover.and_then(TargetRollover::ready),
            ])
        })
        .map(drop)
        .map_err(|error| StoreError::failed("writing a target of a decision", &error))
}
