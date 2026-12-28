//! The secrets of the server that each lie in a file of their own ([`ServerSecret`]): the temporary
//! file of a write, which no archive holds, the look for a secret of a backup with no passphrase, and
//! what a restore does with a secret that all nodes share.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType};
use rustix::io::Errno;
use tadoru_core::{NodeSecret, ServerSecret, SharedSecret};

use super::directories::{IN_THE_WAY, LINK, refused};
use super::{Left, Message, PinnedRoot, Staged, failed_at, left, left_at, seal_key, secret_file};
use crate::error::StoreError;

/// The directory that a look for a secret walks.
const SECRETS: &str = "secrets";
/// The directory of the shared secrets below it.
const SHARED: &str = ServerSecret::Shared(SharedSecret::OidcClientSecret).directory();
/// The directory of the secrets of the node below it.
const NODE: &str = ServerSecret::Node(NodeSecret::TlsPkcs12Password).directory();

/// The path of the file of `secret` from the state root.
fn file_of(secret: ServerSecret) -> PathBuf {
    directory_of(secret).join(secret.name())
}

/// The secret whose write makes a temporary file at `relative` or at a directory above it, by the
/// form of [`ServerSecret::temporary_name`]. It copies no part of the path: the check of an archive
/// asks it of each entry.
fn written_at(relative: &Path) -> Option<ServerSecret> {
    let mut parts = relative.components().map(|part| part.as_os_str());
    if parts.next()? != SECRETS {
        return None;
    }
    let (directory, name) = (parts.next()?, parts.next()?.to_str()?);
    let name = name.strip_prefix('.')?.strip_suffix(".tmp")?;
    ServerSecret::all().find(|secret| directory == secret.directory() && name == secret.name())
}

fn directory_of(secret: ServerSecret) -> PathBuf {
    Path::new(SECRETS).join(secret.directory())
}

/// Whether `relative` is at or below the temporary file of a write of a secret. That write is not
/// committed, so the value is not in force and may never be, and no archive carries it.
pub(super) fn uncommitted(relative: &Path) -> bool {
    written_at(relative).is_some()
}

/// Why an archive that names the temporary file of a write of a shared secret is refused, after the
/// name.
const UNCOMMITTED_REFUSAL: &str =
    "is the temporary file of a write of a shared secret, which no archive carries";
const DIRECTORY_REFUSAL: &str =
    "is a file, and that is the name of the directory of the shared secrets";
const BELOW_REFUSAL: &str =
    "is in a directory, and that is the name of the file of a shared secret";
const CASE_REFUSAL: &str = "spells a name of the shared secrets in another case, and a file system \
     that folds case takes the two for one";

/// The refusal of `relative`, a path of an archive, where it takes a name of the shared secrets for
/// something else: a file at the name of their directory, a path below the file of one, the
/// temporary file of a write of one, and each of these names in another case. A backup of an older
/// build can hold the temporary file of a secret of the node, so that one passes.
///
/// It copies no part of the path: the check of an archive asks it of each entry.
pub(super) fn refused_in_an_archive(relative: &Path) -> Option<&'static str> {
    let mut parts = relative.to_str()?.split('/');
    let (top, directory) = (parts.next()?, parts.next()?);
    if !folds_to(top, SECRETS.chars()) || !folds_to(directory, SHARED.chars()) {
        return None;
    }
    if (top, directory) != (SECRETS, SHARED) {
        return Some(CASE_REFUSAL);
    }
    let Some(name) = parts.next() else {
        return Some(DIRECTORY_REFUSAL);
    };
    SharedSecret::ALL.into_iter().find_map(|secret| {
        let temporary = "."
            .chars()
            .chain(secret.name().chars())
            .chain(".tmp".chars());
        if folds_to(name, temporary) {
            return Some(UNCOMMITTED_REFUSAL);
        }
        if !folds_to(name, secret.name().chars()) {
            return None;
        }
        match (name == secret.name(), parts.clone().next()) {
            (false, _) => Some(CASE_REFUSAL),
            (true, Some(_)) => Some(BELOW_REFUSAL),
            (true, None) => None,
        }
    })
}

/// Whether a file system that folds case takes `part` for `name`, which is lowercase
/// ASCII. The long s and the Kelvin sign are the two characters outside ASCII that fold to one
/// letter of it.
pub(super) fn folds_to(part: &str, name: impl Iterator<Item = char>) -> bool {
    let folded = part.chars().map(|character| match character {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        character => character.to_ascii_lowercase(),
    });
    folded.eq(name)
}

/// When a backup with no passphrase looks for a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    /// Before it copies anything.
    First,
    /// Once the archive is written, before the looks at the folders and the rename.
    Last,
}

/// Refuse a backup with no passphrase where `secrets/` of the state root `root`, which the backup
/// holds at `shown`, holds anything but directories: the keys of the signed zones, a temporary file
/// and a file that no code knows count too. The archive would carry it in the clear, or leave it out
/// with no word. No lock holds a writer off, so a secret that is written after the last look is not
/// seen. The look goes down from the held directory, so a root that moved away is not taken for one
/// with no secret.
///
/// The key that seals the second factors does not refuse it, nor its temporary file, each by its
/// exact name and as a regular file with no second name: else the first person who turns a second
/// factor on would stop the backups of a node with no passphrase. `true` where the key stands. The
/// archive leaves it out.
///
/// # Errors
///
/// The refusal, and each error of the look: a directory that does not read can hold a secret.
pub(super) fn none_kept(root: &OwnedFd, shown: &Path, look: Look) -> Result<bool, StoreError> {
    let mut seal_key = false;
    let Some(kept) = first_kept(root, shown, &mut seal_key)? else {
        return Ok(seal_key);
    };
    let kept = kept.display();
    let why = match look {
        Look::First => format!("{NO_PASSPHRASE}. It holds {kept}"),
        Look::Last => format!(
            "no passphrase was given, and {kept} came to this state root while the backup ran. No \
             archive was written. Give a passphrase and run the backup again"
        ),
    };
    Err(StoreError::failed("encrypting the secrets", &Message(why)))
}

/// Why a backup of a state root with secrets and no passphrase is refused.
pub(super) const NO_PASSPHRASE: &str = "this state root holds secrets and no passphrase was given. \
     An archive with keys in the clear is a way to lose them by ordinary carelessness";

/// The first entry of `secrets/` that is no directory, with no link followed, or `secrets` itself
/// where it is no directory, by its path from the state root. It passes over the key of the second
/// factors ([`seal_key::left_out`]), and `seal_key` says then whether the key stands.
fn first_kept(
    root: &OwnedFd,
    shown: &Path,
    seal_key: &mut bool,
) -> Result<Option<PathBuf>, StoreError> {
    use std::os::unix::ffi::OsStrExt as _;
    let failed = |relative: &Path, error| {
        failed_at(
            "looking for a secret to encrypt",
            &shown.join(relative),
            error,
        )
    };
    let mut waiting = vec![PathBuf::from(SECRETS)];
    while let Some(next) = waiting.pop() {
        let opened = match secret_file::directory(root, &next) {
            Ok(Some(opened)) => opened,
            Ok(None) => continue,
            Err(Errno::LOOP | Errno::NOTDIR) => return Ok(Some(next)),
            Err(error) => return Err(failed(&next, error)),
        };
        // Nothing is left out: the keys of the signed zones are secrets too.
        for entry in Dir::read_from(&opened).map_err(|error| failed(&next, error))? {
            let entry = entry.map_err(|error| failed(&next, error))?;
            let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            let path = next.join(name);
            // A directory at one of these names refuses too, before anything in it is asked.
            if seal_key::left_out(&path) {
                match rustix::fs::statat(&opened, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(found) if seal_key::alone(&found) => *seal_key |= seal_key::is(&path),
                    Ok(_) => return Ok(Some(path)),
                    Err(Errno::NOENT) => {}
                    Err(error) => return Err(failed(&path, error)),
                }
                continue;
            }
            let kind = match entry.file_type() {
                FileType::Unknown => {
                    match rustix::fs::statat(&opened, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(found) => FileType::from_raw_mode(found.st_mode),
                        Err(Errno::NOENT) => continue,
                        Err(error) => return Err(failed(&path, error)),
                    }
                }
                kind => kind,
            };
            match kind {
                FileType::Directory => waiting.push(path),
                _ => return Ok(Some(path)),
            }
        }
    }
    Ok(None)
}

/// Whether `relative` is `secrets/` or below it, where a restore gives a directory its exact mode,
/// with the bits of set-user, set-group and sticky cleared. A start reads a secret only below
/// directories of mode 0700 with none of those bits.
pub(super) fn exact(relative: &Path) -> bool {
    relative.starts_with(SECRETS)
}

/// Whether `relative` is below the directory of the shared secrets, or that directory.
pub(super) fn shared(relative: &Path) -> bool {
    below(relative, SHARED)
}

/// Whether `relative` is below the directory `directory` of `secrets/`, or that directory.
fn below(relative: &Path, directory: &str) -> bool {
    let mut parts = relative.components().map(|part| part.as_os_str());
    parts.next().is_some_and(|part| part == SECRETS)
        && parts.next().is_some_and(|part| part == directory)
}

/// The user of this run.
pub(super) fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Refuse a directory at `shown` of the user `owner`, where the restore runs as `me`: a start does
/// not read a secret below it.
pub(super) fn owner_checked(shown: &Path, owner: u32, me: u32) -> Result<(), StoreError> {
    if owner == me {
        return Ok(());
    }
    Err(StoreError::failed(
        "checking the directories of the secrets",
        &Message(format!(
            "{} belongs to the user {owner}, not to the user of the restore, {me}, so the server \
             cannot read the secret that this archive puts there. Give the directory to that user, \
             as root, and run the restore again",
            shown.display()
        )),
    ))
}

/// Refuse a restore where the name of a shared secret that it places holds anything but a file, or
/// where the name of a secret of the node that it places holds a link or a directory: the placement
/// stops at it, with other secrets gone by then. Its rename replaces a named pipe at the name of a
/// secret of the node, so that one does not refuse. The directories above are looked at already
/// ([`super::places_checked`]).
///
/// # Errors
///
/// The refusal, or a name that does not read.
pub(super) fn files_checked(staged: &Staged, root: &PinnedRoot) -> Result<(), StoreError> {
    for path in placed(staged) {
        let shown = root.path().join(path);
        let failed = |error| failed_at("checking the place of a secret", &shown, error);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let Some(parent) = secret_file::directory(root.handle(), parent).map_err(failed)? else {
            continue;
        };
        match rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => match FileType::from_raw_mode(found.st_mode) {
                FileType::RegularFile => {}
                FileType::Symlink => return Err(refused(&shown, LINK)),
                kind if !shared(path) && kind != FileType::Directory => {}
                _ => return Err(refused(&shown, IN_THE_WAY)),
            },
            Err(Errno::NOENT) => {}
            Err(error) => return Err(failed(error)),
        }
    }
    Ok(())
}

/// Each path of a shared secret, of a secret of the node and of the key of the second factors that
/// the restore of `staged` puts in place.
fn placed(staged: &Staged) -> impl Iterator<Item = &Path> {
    staged
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .filter(|path| shared(path) || below(path, NODE) || seal_key::is(path))
        .filter(|path| left::placed(staged, path))
}

/// What a restore does with a shared secret of this node that it does not replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedHere {
    /// It stays as it is. `sealed` says that the archive holds secrets that no passphrase opened.
    Stays { file: PathBuf, sealed: bool },
    /// It goes: the archive holds other secrets, which take the place of those here, and not this
    /// one.
    Goes { file: PathBuf },
}

/// What the restore of `staged` does with each shared secret that `root` holds now and that the
/// archive does not replace. It reads no value.
pub fn shared_here(staged: &Staged, root: &PinnedRoot) -> Vec<SharedHere> {
    let sealed = staged.sealed.iter().any(|path| path.starts_with(SECRETS));
    SharedSecret::ALL
        .into_iter()
        .map(|secret| file_of(secret.into()))
        .filter(|relative| {
            let here = root.path().join(relative);
            here.symlink_metadata().is_ok_and(|found| found.is_file())
        })
        .filter_map(|relative| {
            let file = root.path().join(&relative);
            match left_at(staged, root, &relative) {
                Left::Stays => Some(SharedHere::Stays { file, sealed }),
                Left::Removed => Some(SharedHere::Goes { file }),
                Left::Placed { .. } | Left::Unknown(_) => None,
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "server_secrets_tests.rs"]
mod tests;
