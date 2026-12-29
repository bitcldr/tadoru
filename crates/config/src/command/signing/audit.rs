//! The end of the audit row of an override: a person ended the hold of a signed zone, or its signing.
//!
//! The override writes the row first, and the write of the witness that carries it out leaves a
//! receipt. So the receipt alone says what became of the override, also after a cut, and its row
//! gets its end from it. The receipt goes once that end is durable.
//!
//! A start proves the rows of the witness before it publishes anything ([`Locked::prove_overrides`]).
//! Without that proof a zone could answer after an end of its hold that a power cut takes back.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use state::{
    AuditState, DecisionHead, DecisionKind, DecisionResult, NewOverride, OverrideEnd, OverrideRow,
    OverrideWay, Recorded, SerialWitness, SigningBasis, SigningDecision, StoreError, TargetRow,
    TargetState,
};
use tadoru_core::{CommandId, CommandState, Revision, UnixSeconds};

use super::debt::sentence_of;
use super::first::OLD_DS_IS_GONE;
use super::on::mark_of_row;
use super::owed::was_made;
use super::release::bounded;
use super::rollover::said::stated_in;
use super::turn::OldDsGone;
use super::walk::Waits;
use crate::command::applying::owner::State;
use crate::command::witness::{apex_key, apex_shown};
use crate::command::{CommandError, Locked};

/// Why an override with no receipt is `failed`.
fn not_carried_out(row: &OverrideRow) -> String {
    format!(
        "the override of {} was not carried out, and the zone stays as it was. Look for the cause in \
         the log of the server",
        apex_shown(&row.apex)
    )
}

/// Why an override is `failed` whose receipt says no reason.
const ENDED: &str = "a restore ended this before it was carried out";

/// Why an answer to the gate of a first signature is `failed` whose command says no reason.
const ANSWER_ALONE: &str = "the change that this answer was for was not carried out, so the answer \
                            counts for nothing";

/// The result of an answer to the gate of a first signature that counts.
const OLD_DS_ENDED: &str = "the old DS records of the name count as gone";

/// The answer of an override that ended a signing.
const SIGNING_ENDED: &str = "the signing ended";

/// What the receipt of an override says of its row.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Its work goes on.
    Open,
    Applied(String),
    Failed(String),
}

/// The answer of an override that says something about a rollover, or `None` for each other one. It says
/// what was done at that time and promises nothing of later: a restore can have taken it away. The one about
/// a server does not say whether the store kept it, because that would tell which servers are asked.
fn said_answer(row: &OverrideRow) -> Option<Cow<'static, str>> {
    Some(Cow::Borrowed(match row.asked {
        OverrideWay::Finish => {
            "the goal was set to finish with the new key. Each wait started again, and each earlier \
             statement went"
        }
        OverrideWay::CancelRollover => {
            "the goal was set to cancel and keep the old key. Each wait started again, and each earlier \
             statement went"
        }
        OverrideWay::StateServer => {
            return Some(Cow::Owned(format!(
                "a person stated that {}. It counts only for a server that was silent in a look of this \
                 step. The next look shows what is still missing",
                stated_in(&row.said)
            )));
        }
        OverrideWay::StateParent => {
            return Some(Cow::Owned(format!(
                "a person stated that {}. A statement of this step that says more still counts. To take a \
                 statement back, choose the goal again and start each wait again",
                stated_in(&row.said)
            )));
        }
        OverrideWay::StateList => {
            return Some(Cow::Owned(format!(
                "a person stated that {}. The statement ends with a look that sees another server or a \
                 parent of the zone, with another list, with the end of the signing, or with a restore",
                stated_in(&row.said)
            )));
        }
        OverrideWay::Serve | OverrideWay::Leave | OverrideWay::Delete | OverrideWay::Resume => {
            return None;
        }
    }))
}

/// Whether a decision of `kind` is the receipt of an override, and not a step of a generation.
fn is_receipt(kind: DecisionKind) -> bool {
    matches!(
        kind,
        DecisionKind::Release | DecisionKind::Leave | DecisionKind::Said
    )
}

/// Whether a restore ended the decision of `head`.
fn is_void(head: &DecisionHead) -> bool {
    let end = head.end.as_ref();
    end.is_some_and(|end| end.result == DecisionResult::Void)
}

/// How `row` ends by `receipt`, the decision of its command. No receipt that fits means that nothing
/// was carried out, because the write that carries it out leaves one.
fn judge(row: &OverrideRow, receipt: Option<&SigningDecision>) -> Verdict {
    let fits = receipt.and_then(|receipt| Some((receipt, receipt.carried_out(row)?)));
    let Some((receipt, stored)) = fits else {
        return Verdict::Failed(not_carried_out(row));
    };
    let end = receipt.head.end.as_ref();
    // The signing ended also while its old files are still there. A restore can end a decision as void
    // after its work was done, and `made` then says so.
    if stored.state == TargetState::Done || end.is_some_and(|end| end.made == Some(true)) {
        if let Some(answer) = said_answer(row) {
            return Verdict::Applied(answer.into_owned());
        }
        return Verdict::Applied(match stored.target.row {
            TargetRow::Signed(new) => {
                format!(
                    "the hold ended with the signed version of the serial {}",
                    new.serial
                )
            }
            // What became of the key file, where a zone was named and the target itself is done.
            TargetRow::Unsigned(_) | TargetRow::Stays => (stored.target.zone_id.as_ref())
                .filter(|_| stored.state == TargetState::Done)
                .and_then(|_| sentence_of(receipt))
                .unwrap_or_else(|| String::from(SIGNING_ENDED)),
        });
    }
    let Some(end) = end else {
        return Verdict::Open;
    };
    let problem = stored.problem.as_ref().or(end.problem.as_ref());
    Verdict::Failed(problem.map_or_else(|| String::from(ENDED), Clone::clone))
}

/// Whether the generation of `decision` carries out `row`. Its end then gives the row its end.
fn is_by_generation(row: &OverrideRow, decision: &SigningDecision) -> bool {
    !is_receipt(decision.head.kind) && decision.carried_out(row).is_some()
}

impl Locked<'_> {
    /// The command of each receipt of an override that was carried out, by what the store holds alone. The
    /// one of an end of signing is open while the old files are there, and it was carried out all the same.
    fn receipts(&self) -> Vec<CommandId> {
        let Some(protected) = self.protected_names() else {
            return Vec::new();
        };
        let carried_out = |head: &&DecisionHead| match head.kind {
            DecisionKind::Leave => true,
            kind => is_receipt(kind) && head.end.is_some(),
        };
        let receipts = protected.decisions().iter().filter(carried_out);
        receipts.map(|head| head.command.clone()).collect()
    }

    /// Each override with no end in the ledger. Where the ledger does not say, none is judged here.
    /// One that was carried out has its receipt in the witness, and [`Self::receipts`] finds that
    /// without the ledger.
    fn received_overrides(&self) -> Vec<OverrideRow> {
        self.control.received_overrides().unwrap_or_else(|error| {
            tracing::error!(
                error = error.to_string(),
                "the ledger does not give the overrides of signed zones that have no end, so they \
                 wait for the next start"
            );
            Vec::new()
        })
    }

    /// Make the row of the witness durable for each apex that an override with no end names, and for
    /// each one of a receipt. It runs at a start, before anything is published. A start with no
    /// override writes nothing. An override that a generation carries out is left out, because the
    /// recovery of that generation proves its rows, or the start withholds the name. The names of the
    /// receipts come from the last read of the whole witness, so none of them is read here, and each one
    /// is proven also where the ledger does not give its open overrides. The proof of a row lets no name go
    /// that a change with no proven end withholds.
    ///
    /// # Errors
    ///
    /// The proof that failed. What the store shows can then go with a power cut, so the start must
    /// publish nothing.
    pub(super) fn prove_overrides(&self, now: UnixSeconds) -> Result<(), CommandError> {
        let mut apexes: BTreeSet<Vec<u8>> = BTreeSet::new();
        for row in self.received_overrides() {
            // The word of a person for a first signature rests on the row of its command alone.
            if row.asked == OverrideWay::Resume {
                continue;
            }
            let is_left_out = match self.decision_of(&row.command) {
                Ok(decision) => decision.is_some_and(|decision| is_by_generation(&row, &decision)),
                Err(error) => {
                    // Nothing says then what carries it out, so its name is proven too.
                    let problem = error.to_string();
                    tracing::error!(
                        command = row.command.as_str(),
                        zone = apex_shown(&row.apex),
                        problem,
                        "the decision of an override does not read, so the start proves the row of \
                         its zone, and the override gets its end later"
                    );
                    false
                }
            };
            if !is_left_out {
                apexes.insert(row.apex);
            }
        }
        // With no such read there is no receipt either.
        if let Some(facts) = self.protected_names() {
            for command in self.receipts() {
                apexes.extend(facts.ended_by(&command).map(|line| line.apex.clone()));
            }
        }
        if apexes.is_empty() {
            return Ok(());
        }
        let apexes: Vec<Vec<u8>> = apexes.into_iter().collect();
        let active = self.generations.current().map_err(CommandError::Invalid)?;
        self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))
            .map_err(|error| {
                let zones: Vec<String> = apexes.iter().map(|apex| apex_shown(apex)).collect();
                CommandError::Storage(StoreError::Failed {
                    operation: "proving the end of an override of a signed zone at the start",
                    problem: format!(
                        "{error}. Nothing says yet whether the hold of {} ended, so no zone is \
                         served. Make sure that the disk is healthy and has room, then start the \
                         server again",
                        zones.join(", ")
                    ),
                })
            })?;
        Ok(())
    }

    /// Give each override that a cut left its end, after the start published. One that does not get
    /// it stays with the owner, and a later pass of the watcher tries it again.
    pub(in crate::command) fn settle_overrides(&self, now: UnixSeconds) {
        if self.protected_names().is_none() {
            return;
        }
        self.forget_voided();
        let mut commands: BTreeSet<String> = BTreeSet::new();
        // The end of a hold that waits for its publication needs its receipt for that.
        let leaves = self.unsettled().leaves();
        let waits = |command: &CommandId| leaves.iter().any(|(_, own)| own == command);
        let received = self.received_overrides().into_iter();
        let commands = received
            .map(|row| row.command)
            .chain(self.receipts())
            .filter(|command| !waits(command) && commands.insert(command.to_string()));
        for command in commands {
            self.end_by_receipt(&command, now);
        }
    }

    /// Let each receipt go that a restore made void, where the ledger that stands has no row that waits
    /// for it. The restore put another ledger in place, and each such receipt would keep its place in
    /// the store for ever. A failure leaves them to the next start.
    fn forget_voided(&self) {
        let is_void = |head: &DecisionHead| is_receipt(head.kind) && is_void(head);
        let names = self.protected_names();
        if !names.is_some_and(|names| names.decisions().iter().any(is_void)) {
            return;
        }
        let active = self.generations.current().map_err(Waits::from);
        let gone = active.and_then(|active| {
            let call = |store: &SerialWitness, basis: &SigningBasis| {
                store.forget_voided(&self.control, basis)
            };
            Ok(self.on_store(active, call)?)
        });
        match gone {
            Ok(0) => {}
            Ok(gone) => tracing::info!(
                gone,
                "the receipts of overrides from before the last restore went, because no row of the \
                 ledger waits for them"
            ),
            Err(Waits(problem)) => tracing::warn!(
                problem,
                "the receipts of overrides from before the last restore stay until the next start"
            ),
        }
    }

    /// [`Self::settle_override`], where one that fails stays with the owner.
    pub(super) fn end_by_receipt(&self, command: &CommandId, now: UnixSeconds) {
        if let Err(Waits(problem)) = self.settle_override(command, now) {
            self.owes_an_end(command, &problem);
        }
    }

    /// End the override whose change `command` was not decided and is written off, where it waits for its
    /// end. The turn that asked for the change got no answer, and no decision is left to end the row by.
    pub(super) fn end_undecided_override(&self, command: &CommandId, now: UnixSeconds) {
        let row = self.control.signing_override(command);
        // A read that fails here fails again below, and the owner then keeps it for a later try.
        if row.is_ok_and(|row| row.is_none_or(|row| row.state != AuditState::Received)) {
            return;
        }
        self.end_by_receipt(command, now);
    }

    /// Write the word `gone` of a person into the audit, at `received`. It clears nothing before
    /// [`Self::end_answer_of`].
    ///
    /// # Errors
    ///
    /// Each error of the store. The row can stand all the same, so the caller ends it.
    pub(super) fn keep_answer(&self, gone: &OldDsGone, now: UnixSeconds) -> Result<(), StoreError> {
        let new = NewOverride {
            audit: gone.audit,
            command: &gone.command,
            apex: &apex_key(&gone.apex),
            asked: OverrideWay::Resume,
            actor: gone.acting.id(),
            by: &gone.acting,
            shown: &gone.shown,
            said: OLD_DS_IS_GONE,
        };
        self.control.record_resume(&new, gone.mark, now)
    }

    /// End the word of a person that came with `command`, where one waits, by the end that the ledger has
    /// of this command. While the command is open, the word waits, and it clears nothing.
    ///
    /// # Errors
    ///
    /// The ledger that did not take it. A later try ends it, as a start does.
    pub(super) fn end_answer_of(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let row = self.control.signing_override(command)?;
        let waits = |row: &OverrideRow| {
            row.asked == OverrideWay::Resume && row.state == AuditState::Received
        };
        let Some(row) = row.filter(waits) else {
            return Ok(());
        };
        let mark = self.control.mark_of_resume(&row)?;
        // A cut can leave the answer with no row of its command. Another command can then take the id,
        // and it says nothing of this answer.
        let is_own = |recorded: &Recorded| mark_of_row(recorded) == Some(mark);
        let recorded = self.control.get(command)?.filter(is_own);
        let problem = recorded
            .as_ref()
            .and_then(|recorded| recorded.problem.as_deref());
        let problem = bounded(problem.unwrap_or(ANSWER_ALONE));
        let end = match recorded.as_ref().map(|recorded| recorded.state) {
            Some(CommandState::Activated) => OverrideEnd::Applied(OLD_DS_ENDED),
            Some(CommandState::Failed) | None => OverrideEnd::Failed(&problem),
            Some(_) => return Ok(()),
        };
        let ended = self.control.settle_override(&row, end, now)?;
        if ended.state == AuditState::Applied {
            let marks = &self.renewal_marks.old_ds_gone;
            marks.fetch_add(1, Ordering::AcqRel);
        }
        tracing::info!(
            %command,
            zone = apex_shown(&ended.apex),
            is_applied = ended.state == AuditState::Applied,
            "the ledger has the end of the answer that the old DS records of a name are gone"
        );
        Ok(())
    }

    /// [`Self::end_answer_of`], where one that fails stays with the owner.
    pub(super) fn end_answer(&self, command: &CommandId, now: UnixSeconds) {
        if let Err(Waits(problem)) = self.end_answer_of(command, now) {
            self.owes_an_end(command, &problem);
        }
    }

    /// The audit row of `command` did not get its end, for `problem`.
    pub(super) fn owes_an_end(&self, command: &CommandId, problem: &str) {
        self.owner().put(command, Some(State::Result));
        tracing::error!(
            %command,
            problem,
            "an override of a signed zone waits for its end in the ledger, and the server tries it \
             again"
        );
    }

    /// The override that the generation of `decision` carries out, or `None` where it is of none.
    fn override_of(&self, decision: &SigningDecision) -> Result<Option<OverrideRow>, StoreError> {
        let row = self.control.signing_override(&decision.head.command)?;
        Ok(row.filter(|row| is_by_generation(row, decision)))
    }

    /// Whether the override that the generation of `decision` carries out waits for its end.
    pub(super) fn waits_for_its_end(&self, decision: &SigningDecision) -> Result<bool, StoreError> {
        let row = self.override_of(decision)?;
        Ok(row.is_some_and(|row| row.state == AuditState::Received))
    }

    /// Give the override that the generation of `decision` carries out its end, where `current` runs.
    /// The end of the generation is proven. The record of the decision goes after this alone, because
    /// nothing else says what became of the override.
    pub(super) fn end_override_of(
        &self,
        decision: &SigningDecision,
        current: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let Some(row) = self.override_of(decision)? else {
            return Ok(());
        };
        let head_end = decision.head.end.as_ref();
        let problem = head_end.and_then(|end| end.problem.as_deref());
        let is_known =
            head_end.is_none_or(|end| end.result != DecisionResult::Void || end.made.is_some());
        let end = match (was_made(decision, current), is_known) {
            (true, _) => OverrideEnd::Applied(SIGNING_ENDED),
            (false, true) => OverrideEnd::Failed(problem.unwrap_or(ENDED)),
            // A restore ended the change, and nothing says which revision ran before it.
            (false, false) => OverrideEnd::Unknown,
        };
        let ended = self.control.settle_override(&row, end, now)?;
        tracing::info!(
            command = row.command.as_str(),
            zone = apex_shown(&ended.apex),
            is_applied = ended.state == AuditState::Applied,
            "the ledger has the end of an override that ends the signing of a zone"
        );
        Ok(())
    }

    /// Give the override `command` its end by its receipt, and then let the receipt go. It can run
    /// twice. The rows of its apex are proven before it runs. `false` where neither store has an
    /// override of that name, and where a generation carries it out, whose end then gives it.
    pub(super) fn settle_override(
        &self,
        command: &CommandId,
        now: UnixSeconds,
    ) -> Result<bool, Waits> {
        if self.protected_names().is_none() {
            // With no receipt to read, each override looks as if nothing was carried out.
            return Err(Waits(String::from("the serial witness is not open")));
        }
        let row = self.control.signing_override(command)?;
        if row
            .as_ref()
            .is_some_and(|row| row.asked == OverrideWay::Resume)
        {
            self.end_answer_of(command, now)?;
            // A decision of the command has an end of its own.
            return Ok(self.decision_of(command)?.is_none());
        }
        if let Some(row) = &row
            && row.state == AuditState::Received
            && said_answer(row).is_some()
        {
            // The write of the words can have no known end, and no other proof of it comes.
            let (active, apexes) = (self.generations.current()?, [row.apex.clone()]);
            self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
        }
        let receipt = self.decision_of(command)?;
        let own = row.as_ref().zip(receipt.as_ref());
        if own.is_some_and(|(row, receipt)| is_by_generation(row, receipt)) {
            return Ok(false);
        }
        let receipt = receipt.filter(|receipt| is_receipt(receipt.head.kind));
        let fits = row.as_ref().zip(receipt.as_ref());
        let fits = fits.is_some_and(|(row, receipt)| receipt.carried_out(row).is_some());
        let unfit = receipt.as_ref().filter(|_| !fits);
        if let Some(receipt) = unfit.filter(|receipt| is_void(&receipt.head)) {
            // A restore brought another ledger. The receipt then only says which key file is the one of
            // an ended signing, and it goes once a new key is in its place.
            match self.is_kept(receipt) {
                true => self.renewal_marks.set_told(command),
                false => self.forget(command)?,
            }
        } else if unfit.is_some() {
            // No write of this server leaves a receipt without its audit row. One line in each run
            // is enough.
            self.renewal_marks.set_told(command);
            tracing::error!(
                %command,
                "the witness has the receipt of an override of a signed zone, and the ledger has \
                 no row that fits it, so the receipt stays"
            );
        }
        let Some(row) = row else {
            return Ok(receipt.is_some());
        };
        let end = match judge(&row, receipt.as_ref()) {
            Verdict::Open => return Ok(true),
            Verdict::Applied(answer) => (true, answer),
            Verdict::Failed(problem) => (false, problem),
        };
        let end = match &end {
            (true, answer) => OverrideEnd::Applied(answer),
            (false, problem) => OverrideEnd::Failed(problem),
        };
        // It writes the row also where the row has its end, so that end is durable before the receipt
        // goes.
        let ended = self.control.settle_override(&row, end, now)?;
        tracing::info!(
            %command,
            zone = apex_shown(&ended.apex),
            asked = ended.asked.word(),
            state = ?ended.state,
            "the ledger has the end of an override of a signed zone"
        );
        // It stays while old files are there, and while a key file of the ended signing is at its place.
        if let Some(receipt) = receipt.filter(|receipt| fits && receipt.head.end.is_some()) {
            match self.is_kept(&receipt) {
                true => self.renewal_marks.set_told(command),
                false => self.forget(command)?,
            }
        }
        Ok(true)
    }

    /// Let the receipt `command` go.
    fn forget(&self, command: &CommandId) -> Result<(), Waits> {
        let active = self.generations.current()?;
        self.on_store(active, |store, basis| store.forget_decision(command, basis))?;
        Ok(())
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
