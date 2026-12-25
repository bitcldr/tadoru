//! The files that a write or a removal takes away from the config root: what is kept of each, and
//! what a start does with one that a stop left under its hidden name.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use settings::error::ConfigError;
use settings::max_bytes_of;

use super::{COPIES, ConfigManager, MAX_DEPTH, Record, in_root, keep_copy_or};
use crate::generation::ConfigGeneration;
use crate::walk::{Directory, Kind, Refused, may_be_cut, name_behind};

/// What the log says for a save that a write or a removal took away.
const LATE: &str = "a file was saved in the moment before the server wrote or removed it; the \
                    configuration that is running stays, and the text of the save is kept";

/// How a refusal of a copy ends where the file stays under its hidden name, which the refusal of
/// the write names after it.
const NOT_KEPT: &str = "so this text has no copy";

/// What a write or a removal that happened took away.
pub(super) struct Taken {
    /// The copies of the saves that came after the look of the caller.
    pub(super) copies: Vec<PathBuf>,
    /// Why such a save has no copy, with the name of the hidden file that holds it. The caller
    /// records the write or the removal first, and then gives this as its error.
    pub(super) unkept: Option<ConfigError>,
}

impl ConfigManager {
    /// Write `contents` to `relative` in the config root, over the file whose bytes `seen` the
    /// caller read and judged. The file that the write really takes away is compared with them: a
    /// save that came after the look is copied to `overwritten` and said in the log. An error says
    /// that the write did not happen, or that its file is not at its name.
    pub(super) fn write_back(
        &self,
        relative: &Path,
        contents: &[u8],
        seen: Option<&[u8]>,
    ) -> Result<Taken, ConfigError> {
        let mut copies = Vec::new();
        let written = crate::walk::write_below(
            &self.roots.config.path,
            relative,
            contents,
            crate::CONFIG_FILE_MODE,
            max_bytes_of(relative),
            &mut |taken| {
                // The text of the revision itself is in the revision, so no copy says more.
                if seen == Some(taken) || contents == taken {
                    return Ok(());
                }
                self.keep_late(relative, taken)
                    .map(|copy| copies.push(copy))
            },
        );
        taken(written, copies)
    }

    /// Remove the file at `relative` in the config root, whose bytes `seen` the caller read and
    /// judged, with a copy of a save that came after the look, as [`ConfigManager::write_back`].
    pub(super) fn take_away(&self, relative: &Path, seen: &[u8]) -> Result<Taken, ConfigError> {
        let mut copies = Vec::new();
        let removed = crate::walk::remove_below(
            &self.roots.config.path,
            relative,
            max_bytes_of(relative),
            &mut |taken| {
                if seen == taken {
                    return Ok(());
                }
                self.keep_late(relative, taken)
                    .map(|copy| copies.push(copy))
            },
        );
        taken(removed, copies)
    }

    /// Keep a copy of `taken`, a save that a write or a removal of `relative` took away.
    fn keep_late(&self, relative: &Path, taken: &[u8]) -> Result<PathBuf, ConfigError> {
        let copy = keep_copy_or(&self.roots.state.path, relative, taken, COPIES, NOT_KEPT)?;
        tracing::warn!(file = %relative.display(), copy = %copy.display(), "{LATE}");
        Ok(copy)
    }

    /// Settle what a stop in the middle of a write or a removal left in the config root: a file
    /// under a hidden name. It is the next text of the server, whole or cut, or the file that the
    /// server had just taken away. Nothing else reads such a name, so a save in it is lost to
    /// everybody. A text that the running revision holds, or that the server wrote, at the path of
    /// the name is no save. Any other text is copied to `overwritten`. Then the hidden file goes.
    /// One that cannot be read or copied stays under its name for the next start, and the log names
    /// it.
    pub(super) fn settle_taken(&self, generation: &ConfigGeneration) {
        let root = &self.roots.config.path;
        let record = Record::read(&self.roots.state.path).usable();
        let known = |path: &Path, text: &[u8]| {
            let digest = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(text));
            generation
                .manifest
                .iter()
                .any(|entry| entry.path == path && entry.digest == digest)
                || record
                    .as_ref()
                    .is_some_and(|record| record.holds(path, &digest))
        };
        let settled = Directory::root(root)
            .and_then(|held| self.settle_taken_in(&held, Path::new(""), 0, &known));
        if let Err(refused) = settled {
            unlooked(refused);
        }
    }

    fn settle_taken_in(
        &self,
        held: &Directory,
        within: &Path,
        depth: usize,
        known: &dyn Fn(&Path, &[u8]) -> bool,
    ) -> Result<(), Refused> {
        let names = held.names()?.collect::<Result<Vec<_>, _>>()?;
        for hidden in names {
            let relative = within.join(&hidden);
            let Some(name) = name_behind(&hidden) else {
                let below = depth + 1 < MAX_DEPTH
                    && crate::watcher::skipped(&relative).is_none()
                    && matches!(held.kind(&hidden), Ok(Kind::Directory));
                // One directory that cannot be read keeps nothing from the others.
                if below
                    && let Err(refused) = held
                        .open(&hidden)
                        .and_then(|below| self.settle_taken_in(&below, &relative, depth + 1, known))
                {
                    unlooked(refused);
                }
                continue;
            };
            let path = within.join(name);
            // A long name is cut in the hidden one, so it can be the name of another file, whose
            // text says nothing about this one.
            let whole = !may_be_cut(name);
            let limit = max_bytes_of(&path);
            let settled = held.settle_file(&hidden, OsStr::new(name), limit, &mut |text| {
                if whole && known(&path, text) {
                    return Ok(());
                }
                let copy = keep_copy_or(&self.roots.state.path, &path, text, COPIES, NOT_KEPT)?;
                tracing::warn!(
                    file = %path.display(),
                    copy = %copy.display(),
                    "the server stopped while it wrote or removed a file, and a text was left \
                     under a hidden name: a save that it had taken away, or its own text, \
                     unfinished; the text is kept"
                );
                Ok(())
            });
            if let Err(refused) = settled {
                // The words of the refusal are about a write, so the log gives its reason alone.
                let refused = match refused {
                    Refused::Unkept { why, .. } => *why,
                    refused => refused.into_config("configuration"),
                };
                tracing::error!(
                    file = %relative.display(),
                    error = %refused,
                    "a stop left a file under a hidden name, and it stays there"
                );
            }
        }
        Ok(())
    }
}

/// Say that a directory of the config root was not looked through, and why.
fn unlooked(refused: Refused) {
    tracing::error!(
        error = %refused.into_config("configuration"),
        "could not look for the files that a stop left in a directory of the config root"
    );
}

/// The answer of a write or a removal that ended with `done`.
fn taken(done: Result<(), Refused>, copies: Vec<PathBuf>) -> Result<Taken, ConfigError> {
    let unkept = match done {
        Ok(()) => None,
        Err(refused @ Refused::Unkept { done: true, .. }) => Some(in_root(refused)),
        Err(refused) => return Err(in_root(refused)),
    };
    Ok(Taken { copies, unkept })
}

/// The end of a write or a removal that happened: the refusal of a save with no copy, or the answer
/// of its record. Where both failed, the refusal goes on, because it alone names the save, and the
/// log has the other.
pub(super) fn ended(
    unkept: Option<ConfigError>,
    recorded: Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    let Some(unkept) = unkept else {
        return recorded;
    };
    if let Err(error) = recorded {
        tracing::error!(%error, "could not record what this server wrote into the config root");
    }
    Err(unkept)
}

/// Say where the copy of an edit is, where the write or the removal that it was made for failed.
pub(super) fn copied_for_nothing(file: &Path, copy: Option<PathBuf>) {
    if let Some(copy) = copy {
        tracing::warn!(
            file = %file.display(),
            copy = %copy.display(),
            "an edit was copied before a write or a removal of its file, which then failed; the \
             text is kept"
        );
    }
}
