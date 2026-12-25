//! The owner of a generation that changes signed zones and whose end is not durable yet, behind
//! the gate of the applier.
//!
//! Such a generation writes its decision first and moves the pointer, the journals and the rows of
//! the serial witness after it. From the decision to the publication of the end, no other writer
//! may change a zone or make a generation: that is the bar. After it, a result or a drop can wait
//! for its last write. Then each writer goes on, and only a second generation waits.
//!
//! Every writer meets it where it takes the lock ([`Purpose`](super::Purpose)), and every
//! generation meets it again right before it starts ([`AfterTry::generation`]
//! (super::AfterTry::generation)). The recovery of a start fills it (`command/signing/owed.rs`). No
//! generation of this build does.

use std::sync::{Mutex, PoisonError};

use tadoru_core::CommandId;

/// How far a generation that the owner holds came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum State {
    /// The decision is written, or its write has no known end.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no path of this build writes a decision, so only a test makes one"
        )
    )]
    Deciding,
    /// The decision is there, and its steps go on.
    Walking,
    /// The decision is there, and this build does not carry out a change of its kind. A later build
    /// ends it. It writes nothing, so it can stand beside the one that does.
    OtherKind,
    /// The steps ended, and what the clients see is behind the rows until the next publish.
    Publishing,
    /// The end is proven and published. The row of the ledger or a cleanup is still owed.
    Result,
    /// No decision was made. The files, the revision or the row of the command are still to go.
    Dropping,
}

impl State {
    /// Whether nobody else writes while a generation is here.
    fn bars(self) -> bool {
        match self {
            Self::Deciding | Self::Walking | Self::OtherKind | Self::Publishing => true,
            Self::Result | Self::Dropping => false,
        }
    }
}

/// A generation that the owner holds: its command, and how far it came.
#[derive(Debug)]
struct Owned {
    command: CommandId,
    state: State,
}

/// The changes of signed zones that did not end durably: at most one that writes, and any number
/// that wait for a later build or for their last steps. Only a turn of the held gate reaches
/// it, so no writer sees it change under its own hold.
#[derive(Debug, Default)]
pub(in crate::command) struct Owner {
    owned: Mutex<Vec<Owned>>,
    /// The command that a pass of the watcher named last in the log as the one that it waits for,
    /// so the log says it once for each.
    said: Mutex<Option<CommandId>>,
}

impl Owner {
    /// The command of the generation that bars every other writer, where there is one.
    pub(in crate::command) fn bar(&self) -> Option<CommandId> {
        self.first(State::bars)
    }

    /// The command that a new generation waits for, where there is one: the one that bars every
    /// writer, or else the first that waits for a last write.
    pub(in crate::command) fn open(&self) -> Option<CommandId> {
        self.bar().or_else(|| self.first(|_| true))
    }

    /// Whether `command` was not named in the log of a pass right before: `true` once for each.
    pub(in crate::command) fn first_said(&self, command: &CommandId) -> bool {
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        said.replace(command.clone()).as_ref() != Some(command)
    }

    /// The command of the first generation whose state `wanted` takes.
    fn first(&self, wanted: impl Fn(State) -> bool) -> Option<CommandId> {
        self.owned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|owned| wanted(owned.state))
            .map(|owned| owned.command.clone())
    }

    /// Hold the generation of `command` in `state`, in place of what is held for it, or let it go
    /// where `state` is `None`. Of two that write, each would write under the other, so a second
    /// one is a fault of the caller. A start can hold the ends of more than one.
    pub(in crate::command) fn put(&self, command: &CommandId, state: Option<State>) {
        let mut owned = self.owned.lock().unwrap_or_else(PoisonError::into_inner);
        owned.retain(|owned| owned.command != *command);
        if let Some(state) = state {
            let writes = |state| matches!(state, State::Deciding | State::Walking);
            debug_assert!(
                !writes(state) || !owned.iter().any(|owned| writes(owned.state)),
                "at most one generation writes"
            );
            owned.push(Owned {
                command: command.clone(),
                state,
            });
        }
    }

    /// Each generation that is held, with its state.
    pub(in crate::command) fn held(&self) -> Vec<(CommandId, State)> {
        let owned = self.owned.lock().unwrap_or_else(PoisonError::into_inner);
        let held = owned.iter();
        held.map(|owned| (owned.command.clone(), owned.state))
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(in crate::command) mod tests;
