//! The watch of the state root over one run of a backup or of a restore, with its warning and the
//! sentence of a move that it adds to an error.

use std::rc::Rc;

use state::root_watch::{BeginError, Moved, RootWatch, Unwatched};

use super::Path;

/// The command that watches, for its warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Command {
    Backup,
    Restore,
}

impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Restore => "restore",
        }
    }

    /// When the command looks at the path of a directory that has no watch.
    fn looks(self) -> &'static str {
        match self {
            Self::Backup => "It looks only at its start and at its end that",
            Self::Restore => "It looks only between its steps that",
        }
    }
}

/// The watch of the state root of a run, which counts until its last look.
pub(super) struct Watched {
    watch: Rc<RootWatch>,
    command: Command,
    /// Whether the last look found no move. The run ends its work right after it, so a later move
    /// has no part in it, and a later error does not say one.
    passed: std::cell::Cell<bool>,
}

impl Watched {
    /// Begin the watch of the state root at `path` for a run of `command`.
    pub(super) fn begin(path: &Path, command: Command) -> Result<Self, BeginError> {
        Ok(Self {
            watch: Rc::new(RootWatch::begin(path)?),
            command,
            passed: std::cell::Cell::new(false),
        })
    }

    pub(super) fn watch(&self) -> &Rc<RootWatch> {
        &self.watch
    }

    /// Say on standard error which directories have no watch, where one has none.
    pub(super) fn warn(&self) {
        if let Some(unwatched) = self.watch.unwatched() {
            eprintln!(
                "tadoru {}: {}",
                self.command.name(),
                unwatched_line(unwatched, self.command)
            );
        }
    }

    /// The last look, right before the act that makes the run a success.
    pub(super) fn last(&self) -> Result<(), Moved> {
        self.watch.look()?;
        self.passed.set(true);
        Ok(())
    }

    /// The move that came before the last look, if one did.
    pub(super) fn moved(&self) -> Option<Moved> {
        match self.passed.get() {
            true => None,
            false => self.watch.look().err(),
        }
    }

    /// `error` with a move that came before the last look, where it does not say it already.
    pub(super) fn said(&self, error: String) -> String {
        match self.moved() {
            Some(moved) if !error.contains(&moved.to_string()) => {
                format!("{}. Also, {moved}", error.trim_end_matches('.'))
            }
            _ => error,
        }
    }
}

/// The warning of a run of `command` that has no watch of a directory.
fn unwatched_line(unwatched: &Unwatched, command: Command) -> String {
    let (name, looks) = (command.name(), command.looks());
    match unwatched {
        Unwatched::Part(why) => format!(
            "warning: this {name} cannot watch a part of the path of the state root for a move: \
             {why}. {looks} these directories are at their paths, and it watches the others. Do \
             not move one of them while the {name} runs"
        ),
        Unwatched::All(why) => format!(
            "warning: this {name} cannot watch the state root or any directory above it for a \
             move: {why}. {looks} they are at their paths. Do not move one of them while the \
             {name} runs"
        ),
    }
}
