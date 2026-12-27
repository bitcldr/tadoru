//! The key files of the signed zones in an archive: which of them a backup seals, and what a stage
//! of a restore has of them. A backup takes `secrets/dnssec/<zone id>/keys.toml` alone. The next
//! and the retired files of a zone stay out, because only an open decision of the node needs them.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use zeroize::Zeroizing;

use super::{Entry, Report, Staged, hooks};
use crate::error::StoreError;

/// The longest key file, in octets: `signer::KeyFile::MAX_OCTETS`. This crate cannot depend on
/// `signer`, so a test of the binary holds the two equal.
pub const KEY_FILE_LIMIT: usize = 64 * 1024;

/// What the seal adds to a file: the nonce and the tag of the cipher.
pub(super) const SEAL_OCTETS: u64 = 24 + 16;

/// The longest id of a zone: `zone::ZoneId::MAX`, held equal by the same test.
pub const ZONE_ID_LIMIT: usize = 40;

const DIRECTORY: &str = "secrets/dnssec";
const FILE: &str = "keys.toml";

/// The id of the zone whose key file is at `path` of an archive, or `None` for any other path. Only
/// the exact spelling counts, because a backup writes no other.
pub(super) fn zone_of(path: &Path) -> Option<&str> {
    let below = path.to_str()?.strip_prefix(DIRECTORY)?.strip_prefix('/')?;
    let id = below.strip_suffix(FILE)?.strip_suffix('/')?;
    is_id(id).then_some(id)
}

/// The grammar of `zone::ZoneId`.
fn is_id(id: &str) -> bool {
    let legal = |octet: u8| octet.is_ascii_lowercase() || octet.is_ascii_digit() || octet == b'-';
    (1..=ZONE_ID_LIMIT).contains(&id.len()) && id.bytes().all(legal)
}

/// What a backup did not take of the key files of the signed zones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeysLeftOut {
    /// Each key file that the archive does not carry, and why.
    pub files: Vec<(PathBuf, String)>,
    /// Whether a key file stands here, or stood here when the backup began, and the archive has no
    /// copy of the serial witness, which says which zones were served signed. Then no key file goes
    /// in, and
    /// [`super::Manifest::signing_lost`] says so to a restore.
    pub no_witness: bool,
}

/// What seals the octets of a file under its path in the archive.
pub(super) type Seal<'a> = dyn FnMut(&Path, &[u8]) -> Result<(), StoreError> + 'a;

/// Give each key file under `state_root`, which `root` holds open, that reads to `seal`, with its path in the archive. The
/// judge of the caller ([`Report::key_file`]) reads the same octets that `seal` gets, so the
/// archive holds no octet that it did not see. `witnessed` says that the archive has a copy of the
/// serial witness, and `expected` names the zones that had a key file before that copy
/// ([`standing`]).
///
/// # Errors
///
/// Those of `seal`. A file that does not read is no error: the archive says what it lacks.
pub(super) fn carried(
    (root, state_root): (&OwnedFd, &Path),
    (witnessed, expected): (bool, BTreeSet<String>),
    report: &mut dyn Report,
    seal: &mut Seal<'_>,
) -> Result<KeysLeftOut, StoreError> {
    let mut left = KeysLeftOut::default();
    let directory = state_root.join(DIRECTORY);
    let listed = match super::secret_file::directory(root, Path::new(DIRECTORY)) {
        Ok(None) => Ok((None, BTreeSet::new())),
        Ok(Some(held)) => ids(&held).map(|ids| (Some(held), ids)),
        Err(errno) => Err(errno),
    };
    let (held, mut ids) = match listed {
        Ok(listed) => listed,
        Err(errno) => {
            left.no_witness = !witnessed;
            left.files.push((directory, words(errno)));
            return Ok(left);
        }
    };
    ids.extend(expected.iter().cloned());
    for id in ids {
        let relative = Path::new(DIRECTORY).join(&id).join(FILE);
        // A retirement and a new key can lie between the look at the directory and the open.
        let look = || held.as_ref().map_or(Ok(None), |held| read(held, &id));
        let read = match look() {
            Ok(None) => {
                hooks::key_file_gone(&relative);
                look()
            }
            read => read,
        };
        let judged = match read {
            Ok(None) if !expected.contains(&id) => continue,
            Ok(None) if witnessed => Err(String::from(WENT_AWAY)),
            Ok(None) => {
                left.no_witness = true;
                continue;
            }
            Ok(Some(_)) | Err(_) if !witnessed => {
                left.no_witness = true;
                continue;
            }
            Ok(Some(octets)) => report.key_file(&id, &octets).map(|()| octets),
            Err(why) => Err(why),
        };
        match judged {
            Ok(octets) => seal(&relative, &octets)?,
            Err(why) => left.files.push((state_root.join(relative), why)),
        }
    }
    Ok(left)
}

const WENT_AWAY: &str = "it went away while the backup ran";

/// What [`carried`] says where no directory of secrets stands any more.
pub(super) fn gone(
    state_root: &Path,
    (witnessed, expected): (bool, BTreeSet<String>),
) -> KeysLeftOut {
    let file = |id: &String| {
        let path = state_root.join(DIRECTORY).join(id).join(FILE);
        (path, String::from(WENT_AWAY))
    };
    match witnessed {
        true => KeysLeftOut {
            files: expected.iter().map(file).collect(),
            no_witness: false,
        },
        false => KeysLeftOut {
            files: Vec::new(),
            no_witness: !expected.is_empty(),
        },
    }
}

/// The ids of the zones that have a key file under `state_root`, read or not. Where the directory
/// does not read, none: [`carried`] says so then.
pub(super) fn standing(state_root: &Path) -> BTreeSet<String> {
    let directory = state_root.join(DIRECTORY);
    let Ok(Some(held)) = opened(rustix::fs::CWD, &directory) else {
        return BTreeSet::new();
    };
    let mut ids = ids(&held).unwrap_or_default();
    ids.retain(|id| directory.join(id).join(FILE).symlink_metadata().is_ok());
    ids
}

/// The names in `held` that are ids of zones.
fn ids(held: &OwnedFd) -> Result<BTreeSet<String>, Errno> {
    let mut ids = BTreeSet::new();
    for entry in rustix::fs::Dir::read_from(held)? {
        let entry = entry?;
        let name = entry.file_name().to_str().unwrap_or_default();
        if is_id(name) {
            ids.insert(name.to_owned());
        }
    }
    Ok(ids)
}

/// The octets of the key file of the zone `id` below `held`, no more than one past the limit.
fn read(held: &OwnedFd, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let Some(zone) = opened(held, Path::new(id)).map_err(words)? else {
        return Ok(None);
    };
    // With no wait at a pipe.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(&zone, FILE, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(words(errno)),
    };
    let found = file.metadata().map_err(|error| error.to_string())?;
    if !found.is_file() {
        return Err(String::from("it is no regular file"));
    }
    let past = KEY_FILE_LIMIT + 1;
    // The whole room at once, because a buffer that grows leaves its octets behind.
    let mut octets = Zeroizing::new(Vec::with_capacity(past));
    file.take(past as u64)
        .read_to_end(&mut octets)
        .map_err(|error| error.to_string())?;
    match octets.len() == past {
        true => Err(String::from("it is longer than a key file can be")),
        false => Ok(Some(octets)),
    }
}

/// Open the directory `name` of `at`, with no link followed. `None` where nothing is there.
pub(super) fn opened(at: impl std::os::fd::AsFd, name: &Path) -> Result<Option<OwnedFd>, Errno> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(at, name, flags, Mode::empty()) {
        Ok(held) => Ok(Some(held)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

fn words(errno: Errno) -> String {
    std::io::Error::from(errno).to_string()
}

/// A key file of an archive, as a stage has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedKey {
    /// The run did not open it, because it has no passphrase.
    Sealed,
    /// Longer than a key file can be, so the run did not open it.
    TooLong,
    /// The opened file, in the staging directory.
    At(PathBuf),
}

/// Whether `entry` is a key file that is longer than one can be, by its length in the archive.
pub(super) fn too_long(entry: &Entry) -> bool {
    let sealing = if entry.encrypted { SEAL_OCTETS } else { 0 };
    zone_of(&entry.path).is_some() && entry.bytes > KEY_FILE_LIMIT as u64 + sealing
}

/// What an archive says of the signing keys of its node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedSigning {
    /// Each key file of a signed zone, with the id of its zone. The generic placement puts none of
    /// them in place: the restore judges each against the file of the node.
    pub keys: Vec<(String, StagedKey)>,
    /// [`super::Manifest::signing_lost`].
    pub lost: bool,
}

impl Staged {
    /// What the archive says of the signing keys, from one pass over its entries.
    pub fn signing(&self) -> StagedSigning {
        let mut lost = false;
        let of = |entry: &Entry| {
            lost |= super::parts::says_signing_lost(entry);
            let id = zone_of(&entry.path)?.to_owned();
            // The length first, because a passphrase opens no such file.
            let key = match self.sealed.contains(&entry.path) {
                _ if too_long(entry) => StagedKey::TooLong,
                true => StagedKey::Sealed,
                false => StagedKey::At(self.directory.path().join(super::inside(&entry.path))),
            };
            Some((id, key))
        };
        let keys = self.manifest.entries.iter().filter_map(of).collect();
        StagedSigning { keys, lost }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "key_files_tests.rs"]
mod tests;
