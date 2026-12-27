//! What the decisions in the store of the serial witness keep from the rest of the applier.

use std::collections::BTreeSet;

use state::{DecisionHead, DecisionKind};
use tadoru_core::{CommandId, Revision};

use crate::command::{ConfigManager, Locked};

impl Locked<'_> {
    /// The revisions that no prune deletes while the store holds a decision: the two that each
    /// decision names, and each one that the ledger still holds unfinished, because a start leaves
    /// a staged generation for later while the owner holds a change, also one that names no
    /// revision. The start needs the files of both sides to end a change.
    ///
    /// A store with no decision and an owner that holds nothing keep none, and then the ledger is
    /// not read.
    ///
    /// # Errors
    ///
    /// The reason why the store or the ledger does not say it. The caller then deletes nothing.
    pub(in crate::command) fn decided_revisions(&self) -> Result<BTreeSet<Revision>, String> {
        let mut decided = revisions_of(&self.decisions()?);
        if !decided.is_empty() || self.owner().open().is_some() {
            let unfinished = self.control.unfinished();
            let unfinished = unfinished.map_err(|error| error.to_string())?;
            decided.extend(unfinished.iter().filter_map(|row| row.revision));
        }
        Ok(decided)
    }
}

impl ConfigManager {
    /// The command of a decision that did not end, for a command that runs with the server stopped
    /// and makes a generation.
    ///
    /// # Errors
    ///
    /// The reason why the store does not say it. The caller then makes no generation.
    pub(in crate::command) fn open_decision(&self) -> Result<Option<CommandId>, String> {
        let decisions = self.decisions()?;
        let open = decisions.into_iter().find(|head| head.end.is_none());
        Ok(open.map(|head| head.command))
    }

    /// The commands of the changes of keys that the open witness still holds.
    pub(in crate::command) fn keys_open(&self) -> Vec<CommandId> {
        let held = self.witness_lock();
        let decisions = held.as_ref().map(|held| held.protected());
        let decisions = decisions.iter().flat_map(|facts| facts.decisions());
        decisions
            .filter(|head| head.kind == DecisionKind::Keys)
            .map(|head| head.command.clone())
            .collect()
    }

    /// The decisions of the store: those that the open witness holds, and else those of its file.
    fn decisions(&self) -> Result<Vec<DecisionHead>, String> {
        if let Some(held) = self.witness_lock().as_ref() {
            return Ok(held.protected().decisions().to_vec());
        }
        match state::SerialWitness::look(&self.roots.state.path) {
            Ok(state::WitnessLook::Absent) => Ok(Vec::new()),
            Ok(state::WitnessLook::Store { rows, .. }) => Ok(rows.signing.decisions),
            Ok(state::WitnessLook::Damaged { problem }) => Err(problem),
            Ok(state::WitnessLook::Orphans) => Err(String::from(
                "the state file is gone, and a part of it is left",
            )),
            // It holds no decision, and only a start brings it up.
            Ok(state::WitnessLook::Older { version }) if version < state::DECISIONS_SINCE => {
                Ok(Vec::new())
            }
            Ok(state::WitnessLook::Older { version }) => Err(format!(
                "the serial witness has version {version}, which a start brings up first"
            )),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// The revisions that `decisions` name: of each change of a generation its own one, and the one
/// that ran before it.
fn revisions_of(decisions: &[DecisionHead]) -> BTreeSet<Revision> {
    let named = decisions.iter().filter_map(|head| match head.kind {
        DecisionKind::Generation { revision, before } => {
            Some([Some(revision), before].into_iter().flatten())
        }
        DecisionKind::Keys | DecisionKind::Leave | DecisionKind::Release | DecisionKind::Said => {
            None
        }
    });
    named.flatten().map(Revision::new).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
