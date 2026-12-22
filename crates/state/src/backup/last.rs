//! The password that a restore changes last, and the reserved form of the temporary names of the
//! files that it places. The password of the PKCS #12 file of the node opens a file that the restore can place
//! anywhere in the state root, so the restore removes or places that password only after every
//! other file is in place and durable. A cut, a write that fails or a link made after the checks
//! of a run then leaves the old password beside the old file for a run again, never the new
//! password, or none, wherever the archive places that file. A finished restore leaves the same
//! tree.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use super::{
    Entry, PinnedRoot, Staged, Sweep, failed_at, flush_directory, hooks, left, open_directory,
    put_file,
};
use crate::error::StoreError;

/// The password that a restore changes last, after every other file that it puts in place is
/// durable, `secrets/node/tls_pkcs12_password`: it opens the PKCS #12 file of the node, which the
/// restore can place anywhere in the state root, in `secrets/` too.
pub(crate) fn changed_last() -> PathBuf {
    Path::new("secrets/node").join(tadoru_core::NodeSecret::TlsPkcs12Password.name())
}

/// Put each entry of the archive that the restore places into the state root `root`: every file
/// but `last`, then the removal of `last` that `sweep` left to [`Sweep::last`] where a directory of
/// `owned` holds it, then `last`. The answer is each path that was written.
pub(super) fn put_placed(
    staged: &Staged,
    root: &PinnedRoot,
    (sweep, last): (&Sweep, &Path),
    owned: &[&'static str],
) -> Result<Vec<PathBuf>, StoreError> {
    let mut written = Vec::new();
    let mut put = |entry: &Entry| -> Result<(), StoreError> {
        hooks::writing(&entry.path);
        hooks::stops::reached(&entry.path, hooks::stops::Side::Before)?;
        put_file(staged, root, entry)?;
        written.push(entry.path.clone());
        hooks::stops::reached(&entry.path, hooks::stops::Side::After)
    };
    // A secret nobody could open stays in the archive rather than being written back as
    // ciphertext, which would look like a key and not be one. A query log that the plan leaves
    // out stays there too. The copy of the serial witness is merged, and the parts of the state
    // file go in through the copy of a part: neither is ever put in place.
    let placed = |entry: &&Entry| left::placed(staged, &entry.path);
    for entry in staged.manifest.entries.iter().filter(placed) {
        if entry.path != last {
            put(entry)?;
        }
    }
    if owned.iter().any(|owned| last.starts_with(owned)) {
        sweep.last(root.handle(), last)?;
    }
    for entry in staged.manifest.entries.iter().filter(placed) {
        if entry.path == last {
            put(entry)?;
        }
    }
    Ok(written)
}

/// Why an archive that holds a path in the form of a temporary name of a restore is refused, after
/// the name: the placement clears that name before it writes there.
pub(super) const TEMPORARY_REFUSAL: &str = "has a part that ends in .restoring, the form of the \
     temporary name of a file that a restore places, which no backup writes";

/// Whether a part of `relative` has the form of the temporary name of a file that a restore
/// places, `<stem>.restoring`. A restore writes each file there first and renames it onto its name,
/// so that form is reserved: a backup writes no path in it, and the check of an archive refuses
/// one. Then the name that a placement clears is never a path that the archive carries, only a
/// leftover of a run that a cut stopped.
///
/// The extension matches with no regard to case. The setup check refuses a root whose volume folds
/// case, but a directory below a root can fold case of its own, as `chattr +F` gives on ext4, and
/// there `x.RESTORING` is the name `x.restoring`. Outside `generations/`, every part of a path of
/// an archive is ASCII (the check of an archive refuses the rest), so the ASCII fold is the whole
/// fold there. Under `generations/` a part can be outside ASCII, and the one letter outside ASCII
/// that a Unicode fold of case takes to a letter of `restoring` is `ſ` (U+017F) to `s`, which this
/// folds too.
pub(crate) fn temporary_form(relative: &Path) -> bool {
    relative.components().any(|part| {
        Path::new(part.as_os_str())
            .extension()
            .is_some_and(folds_to_temporary)
    })
}

/// Whether `extension` is `restoring` by a fold of case: ASCII letters in either case, and `ſ` for
/// `s`.
fn folds_to_temporary(extension: &std::ffi::OsStr) -> bool {
    let Some(text) = extension.to_str() else {
        return extension
            .as_encoded_bytes()
            .eq_ignore_ascii_case(left::TEMPORARY.as_bytes());
    };
    let mut folded = text.chars().map(|letter| match letter {
        '\u{17f}' => 's',
        letter => letter.to_ascii_lowercase(),
    });
    left::TEMPORARY
        .chars()
        .all(|wanted| folded.next() == Some(wanted))
        && folded.next().is_none()
}

/// Refuse the backup of the secrets that it found, `found` by their paths from the state root,
/// where a path has the reserved form of [`temporary_form`], in any case. A name alone cannot tell a
/// leftover of a restore that a cut stopped from a file that the node uses, so the backup leaves out
/// nothing by its name: it refuses, before it writes or replaces an archive, and says what to do.
pub(super) fn refused_in_a_backup<T>(found: &[(PathBuf, T)]) -> Result<(), StoreError> {
    match found.iter().find(|(relative, _)| temporary_form(relative)) {
        Some((relative, _)) => Err(StoreError::failed(
            "backing up the secrets",
            &super::Message(format!(
                "{} {RESERVED_IN_A_BACKUP}",
                relative.display().to_string().escape_debug()
            )),
        )),
        None => Ok(()),
    }
}

/// Why a backup refuses a secret whose name has the reserved form, after its path.
pub(super) const RESERVED_IN_A_BACKUP: &str = "has a name that ends in .restoring in some case, the \
     form of the temporary name of a file that a restore places, which no archive may hold. If it \
     is the leftover of a restore that stopped, run that restore again, which clears it, or remove \
     it. Else rename it. Then back up again";

impl Sweep {
    /// The sweep that leaves `deferred`, and the directories on its way, to [`Sweep::last`].
    pub(super) fn deferring(mut self, deferred: &Path) -> Self {
        self.deferred = Some(deferred.to_path_buf());
        self
    }

    /// Whether the sweep of the directories leaves the regular file at `relative`: the deferred
    /// file itself.
    pub(super) fn defers_file(&self, relative: &Path) -> bool {
        self.deferred.as_deref() == Some(relative)
    }

    /// Whether the sweep of the directories keeps the directory at `relative`, whatever the
    /// archive carries: a directory strictly above the deferred file. A directory at the path of
    /// the deferred file itself is swept as any other.
    pub(super) fn defers_above(&self, relative: &Path) -> bool {
        self.deferred
            .as_deref()
            .is_some_and(|deferred| deferred != relative && deferred.starts_with(relative))
    }

    /// The sweep of the deferred file `relative` in the state root `state`, after every other file
    /// is placed: the file goes where the archive does not carry it, and so does its directory
    /// where the archive carries nothing below it. Each directory that changes is flushed.
    pub(super) fn last(&self, state: &OwnedFd, relative: &Path) -> Result<(), StoreError> {
        use rustix::fs::AtFlags;
        let (Some(parent), Some(name)) = (relative.parent(), relative.file_name()) else {
            return Ok(());
        };
        if !self.removes_file(relative) {
            return Ok(());
        }
        let directory = match open_directory(state, parent, &self.root.join(parent)) {
            Ok(opened) => opened,
            Err(error) if error.missing => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        // A directory there is one that the first sweep kept, as the archive carries a file below
        // it: it is no file to remove.
        match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found)
                if rustix::fs::FileType::from_raw_mode(found.st_mode)
                    == rustix::fs::FileType::Directory =>
            {
                return Ok(());
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at(
                    "reading a file the archive does not carry",
                    &self.root.join(relative),
                    error,
                ));
            }
        }
        match rustix::fs::unlinkat(&directory, name, AtFlags::empty()) {
            Ok(()) => hooks::removed(relative)?,
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at(
                    "removing a file the archive does not carry",
                    &self.root.join(relative),
                    error,
                ));
            }
        }
        flush_directory(&directory, parent)?;
        drop(directory);
        if self.keeps(parent) {
            return Ok(());
        }
        let (Some(above), Some(parent_name)) = (parent.parent(), parent.file_name()) else {
            return Ok(());
        };
        let above_directory = match open_directory(state, above, &self.root.join(above)) {
            Ok(opened) => opened,
            Err(error) if error.missing => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        match rustix::fs::unlinkat(&above_directory, parent_name, AtFlags::REMOVEDIR) {
            Ok(()) => hooks::removed(parent)?,
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at(
                    "removing a directory the archive does not carry",
                    &self.root.join(parent),
                    error,
                ));
            }
        }
        flush_directory(&above_directory, above)
    }
}
