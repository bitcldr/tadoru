//! The file of the key that seals the seeds of the second factors, in an archive and at a restore. The accounts in
//! the state file and this key belong together: seeds with another key open for nobody.
//!
//! So the key follows the accounts. A restore puts the key of an archive in place only where it takes the accounts
//! of that archive too. In every other case the file of this node stays, and no sweep removes it. A backup with no
//! passphrase carries the accounts and leaves the key out.

use std::path::Path;

use super::Staged;
use super::server_secrets::folds_to;

/// The path of the file from the state root.
pub const SEAL_KEY_FILE: &str = "secrets/accounts/seal.key";
/// The temporary file of the making of the key, which is no key yet.
const TEMPORARY: &str = "secrets/accounts/.seal.key.tmp";

/// Whether `relative` is the file of the key.
pub(super) fn is(relative: &Path) -> bool {
    relative == Path::new(SEAL_KEY_FILE)
}

/// Whether `relative` is at or below the temporary file of a making of the key, which no archive carries.
pub(super) fn uncommitted(relative: &Path) -> bool {
    relative.starts_with(TEMPORARY)
}

/// Whether a backup with no passphrase passes over the regular file `relative`: it is the key or its temporary
/// file, by the exact name. Every other secret refuses that backup.
pub(super) fn left_out(relative: &Path) -> bool {
    is(relative) || relative == Path::new(TEMPORARY)
}

/// Whether the restore of `staged` leaves the entry `relative` in the archive because it is the key, and the
/// accounts of this node stay.
pub(super) fn without_its_accounts(staged: &Staged, relative: &Path) -> bool {
    is(relative) && staged.accounts().is_none()
}

impl Staged {
    /// Whether the archive holds the key that seals the second factors and the restore leaves it there, because it
    /// does not take the accounts of the archive. A key that no passphrase opened does not count.
    pub fn leaves_the_seal_key(&self) -> bool {
        let key = Path::new(SEAL_KEY_FILE);
        self.manifest.entries.iter().any(|entry| entry.path == key)
            && !self.sealed.iter().any(|sealed| sealed == key)
            && without_its_accounts(self, key)
    }

    /// The staged file of the key that seals the second factors, where the restore puts it in place.
    pub fn seal_key(&self) -> Option<std::path::PathBuf> {
        let key = Path::new(SEAL_KEY_FILE);
        (self.manifest.entries.iter().any(|entry| entry.path == key)
            && super::left::placed(self, key))
        .then(|| self.directory.path().join(super::inside(key)))
    }
}

const UNCOMMITTED_REFUSAL: &str = "is the temporary file of a making of the key that seals the second factors, \
                                   which no archive carries";
const DIRECTORY_REFUSAL: &str =
    "is a file, and that is the name of the directory of the key that seals the second factors";
const BELOW_REFUSAL: &str =
    "is in a directory, and that is the name of the file of the key that seals the second factors";
const CASE_REFUSAL: &str = "spells the name of the key that seals the second factors in another case, and a file \
                            system that folds case takes the two for one";

/// The refusal of `relative`, a path of an archive, where it takes the name of the key for something else: a file at
/// the name of its directory, a path below its file, its temporary file, and each of these names in another case. No
/// build wrote an archive with one of them.
///
/// It copies no part of the path: the check of an archive asks it of each entry.
pub(super) fn refused_in_an_archive(relative: &Path) -> Option<&'static str> {
    let mut parts = relative.to_str()?.split('/');
    let (top, directory) = (parts.next()?, parts.next()?);
    if !folds_to(top, "secrets".chars()) || !folds_to(directory, "accounts".chars()) {
        return None;
    }
    if (top, directory) != ("secrets", "accounts") {
        return Some(CASE_REFUSAL);
    }
    let Some(name) = parts.next() else {
        return Some(DIRECTORY_REFUSAL);
    };
    if folds_to(name, ".seal.key.tmp".chars()) {
        return Some(UNCOMMITTED_REFUSAL);
    }
    if !folds_to(name, "seal.key".chars()) {
        return None;
    }
    match (name == "seal.key", parts.next()) {
        (false, _) => Some(CASE_REFUSAL),
        (true, Some(_)) => Some(BELOW_REFUSAL),
        (true, None) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "seal_key_tests.rs"]
mod tests;
