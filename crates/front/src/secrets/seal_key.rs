//! The file of the key that seals the seeds of the second factors, `secrets/accounts/seal.key`: 32 random octets
//! with nothing around them. The seal itself is in `state`.
//!
//! The seeds in the state file open with this one key, and nothing makes it again. So two rules stand over all
//! else here. No code puts a key over a file that is there, whatever that file holds. And no code gives a key to
//! seal with before the file and each directory above it reached the disk, so no power cut leaves a row with no
//! key. A file that does not read is never taken for one that is not there.

use std::fs::File;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustix::fs::{Mode, RenameFlags};
use rustix::io::Errno;
use state::{SealKey, SealingKey};
use tadoru_core::SecretFault;
use zeroize::Zeroizing;

use super::files::{
    Cause, Failed, Files, Found, Leaf, READ_FLAGS, Step, Walk, is_link, judge_kept, service,
};

/// The target of each event of this file.
const TARGET: &str = "tadoru::secrets::seal_key";

const NAME: &str = "seal.key";
const TEMPORARY: &str = ".seal.key.tmp";

/// The file, as a log line names it.
const PATH: &str = state::backup::SEAL_KEY_FILE;

/// The codes of a file system that has no rename with [`RenameFlags::NOREPLACE`], and of a filter of system calls
/// that refuses it.
const NO_EXCLUSIVE_RENAME: [Errno; 5] = [
    Errno::INVAL,
    Errno::NOSYS,
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::PERM,
];

/// Why the file gives no key, though it is there or may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealFault {
    #[error("{0}")]
    File(SecretFault),
    #[error("the file has not exactly 32 bytes")]
    WrongLength,
    #[error("every byte of the file is zero")]
    Zero,
}

impl SealFault {
    /// The word of a log line.
    pub const fn word(self) -> &'static str {
        match self {
            Self::File(fault) => fault.word(),
            Self::WrongLength => "wrong_length",
            Self::Zero => "zero",
        }
    }
}

/// What the file is now, where the server holds a key that it must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Instead {
    #[error("the file has another key")]
    Another,
    #[error("the file is gone")]
    Gone,
    #[error("{0}")]
    Unread(SealFault),
}

/// Why there is no key to seal with. Nothing may be sealed then. Each holds a word, or a step and a code of the
/// system, and never an octet of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoSealingKey {
    #[error("the key does not read: {0}")]
    Unread(SealFault),
    #[error("the key did not read before, and its file is gone now")]
    WasThere,
    #[error("the file is not the one of the key that the server holds: {0}")]
    NotTheHeld(Instead),
    #[error("the system gave no random bytes")]
    NoRandom,
    #[error(
        "the file system has no rename that refuses a name that exists, so no key can be made on it"
    )]
    NoExclusiveRename,
    /// A step of the making failed, and no key is there.
    #[error("{0}")]
    Unmade(Failed),
    /// The rename failed, and a look could not tell whether it took.
    #[error("{0}, and a look could not tell whether the key is there")]
    Unknown(Failed),
    /// The key is there, and a power cut can still take it away.
    #[error("the key is there and did not reach the disk: {0}")]
    NotDurable(Failed),
    #[error("the file or a directory above it moved while the key was synced")]
    Moved,
    #[error("the server stops")]
    Stopping,
    #[error("the work ended without its answer")]
    Lost,
}

/// What the server knows of the key.
#[derive(Debug)]
enum Held {
    /// The start found no file, and nothing made one since. The one state in which a key is made.
    NeverThere,
    /// A file is or was there and gave no key. Rows can stand under it, so no key takes its place.
    DidNotRead,
    Key(Arc<SealKey>),
}

/// A key that was read, with the descriptors that it was read through.
struct Placed {
    walk: Walk,
    file: File,
    key: SealKey,
}

/// The key of the run, and its file. The secret task makes the file. Each other holder only reads the key.
#[derive(Clone)]
pub struct Seal {
    files: Files,
    held: Arc<ArcSwap<Held>>,
}

/// The key that the file in the state root of the descriptor `root` gives, by the rules of a start, for a restore. It
/// makes and removes nothing. `None` where no file is there.
///
/// # Errors
///
/// Why a file that is there gives no key. A start with that file has no key either.
pub fn at_a_restore(root: std::os::fd::OwnedFd) -> Result<Option<SealKey>, SealFault> {
    let placed = Seal::unread(Files::at(root)).read()?;
    Ok(placed.map(|placed| placed.key))
}

impl Seal {
    /// What a start does: it removes the temporary file that a stopped write left, reads the key, and warns about
    /// a file that gives none. It makes no key. All goes through one descriptor of the state root that `owner`
    /// holds, for the whole run.
    ///
    /// # Errors
    ///
    /// Where the state root does not open or is no longer the one that `owner` locked.
    pub fn open(owner: &state::owner::Owner) -> Result<Self, Failed> {
        Ok(Self::read_at_start(Files::pinned(owner)?))
    }

    /// The key of `files`, before anything read it.
    pub(super) fn unread(files: Files) -> Self {
        Self {
            files,
            held: Arc::new(ArcSwap::from_pointee(Held::NeverThere)),
        }
    }

    pub(super) fn read_at_start(files: Files) -> Self {
        let seal = Self::unread(files);
        if let Ok(Found::Walked(walk)) = seal.files.walk(Leaf::Accounts, false) {
            match seal.files.remove_leftover(&walk, TEMPORARY) {
                Ok(true) => {
                    tracing::info!(target: TARGET, file = PATH, "removed the temporary file of a making of the key of the second factors that stopped");
                }
                Ok(false) => {}
                Err(failed) => {
                    tracing::warn!(target: TARGET, file = PATH, error = %failed, "the temporary file of a making of the key of the second factors stays; the next making removes it");
                }
            }
        }
        match seal.read() {
            Ok(None) => {}
            Ok(Some(placed)) => seal.hold(Held::Key(Arc::new(placed.key))),
            Err(fault) => {
                tracing::warn!(target: TARGET, file = PATH, reason = fault.word(), "the key that seals the second factors does not read, and the server makes no other one: {fault}");
                seal.hold(Held::DidNotRead);
            }
        }
        seal
    }

    fn hold(&self, held: Held) {
        self.held.store(Arc::new(held));
    }

    /// The key that opens the seeds, or `None` where the server holds none.
    pub(super) fn key(&self) -> Option<Arc<SealKey>> {
        match &**self.held.load() {
            Held::Key(key) => Some(Arc::clone(key)),
            Held::NeverThere | Held::DidNotRead => None,
        }
    }

    /// The key to seal with, for the secret task alone, which takes one ask at a time. The log has a line for a
    /// refusal.
    pub(super) fn sealing(&self) -> Result<SealingKey, NoSealingKey> {
        let answer = self.durable();
        match &answer {
            Ok(_) => {}
            Err(NoSealingKey::NotTheHeld(instead)) => {
                tracing::error!(target: TARGET, file = PATH, "the key that seals the second factors is not in its file any more: {instead}. The second factors open until the server stops. Put the old file back before a restart");
            }
            Err(refused) => {
                tracing::warn!(target: TARGET, file = PATH, "there is no key to seal a second factor with: {refused}");
            }
        }
        answer
    }

    fn durable(&self) -> Result<SealingKey, NoSealingKey> {
        let found = self.read();
        let placed = match (&**self.held.load(), found) {
            (Held::Key(held), Ok(Some(placed))) if placed.key.is(held) => placed,
            (Held::Key(_), Ok(Some(_))) => return Err(NoSealingKey::NotTheHeld(Instead::Another)),
            (Held::Key(_), Ok(None)) => return Err(NoSealingKey::NotTheHeld(Instead::Gone)),
            (Held::Key(_), Err(fault)) => {
                return Err(NoSealingKey::NotTheHeld(Instead::Unread(fault)));
            }
            (Held::NeverThere | Held::DidNotRead, Ok(Some(placed))) => placed,
            (Held::NeverThere | Held::DidNotRead, Err(fault)) => {
                self.hold(Held::DidNotRead);
                return Err(NoSealingKey::Unread(fault));
            }
            (Held::DidNotRead, Ok(None)) => return Err(NoSealingKey::WasThere),
            (Held::NeverThere, Ok(None)) => self.make()?,
        };
        let Placed { walk, file, key } = placed;
        let key = self.key().unwrap_or_else(|| {
            let key = Arc::new(key);
            self.hold(Held::Key(Arc::clone(&key)));
            key
        });
        // Also for a key that was there: an earlier run can have stopped between its rename and these.
        self.sync_all(&walk, &file)
            .map_err(NoSealingKey::NotDurable)?;
        match (self.files).still_names(&walk, Leaf::Accounts, NAME, &file) {
            Ok(true) => {}
            Ok(false) => return Err(NoSealingKey::Moved),
            Err(failed) => return Err(NoSealingKey::NotDurable(failed)),
        }
        // A write into the file since the read keeps its inode, and the syncs can have put those octets on the disk.
        match key_of(&file) {
            Ok(found) if found.is(&key) => Ok(SealingKey::of_durable(key)),
            Ok(_) => Err(NoSealingKey::NotTheHeld(Instead::Another)),
            Err(fault) => Err(NoSealingKey::NotTheHeld(Instead::Unread(fault))),
        }
    }

    fn sync_all(&self, walk: &Walk, file: &File) -> Result<(), Failed> {
        self.files.before(Step::SyncSeal)?;
        state::sync::full(file)
            .map_err(|errno| Failed::io(Step::SyncSeal, &std::io::Error::from(errno)))?;
        self.files.sync_chain(walk)
    }

    /// Make the key where no file is. A file that appears before the rename stays, and is read as the key.
    fn make(&self) -> Result<Placed, NoSealingKey> {
        let made = SealKey::generate().map_err(|_| NoSealingKey::NoRandom)?;
        let walk = self
            .files
            .walk_made(Leaf::Accounts)
            .map_err(NoSealingKey::Unmade)?;
        let placed = self.place(&walk, &made)?;
        // What the name holds now is the key, and not what this memory holds.
        match self.read() {
            Ok(Some(found)) if !placed || found.key.is(&made) => {
                if placed {
                    tracing::info!(target: TARGET, file = PATH, "made the key that seals the second factors");
                }
                Ok(found)
            }
            Ok(Some(_)) => {
                self.hold(Held::DidNotRead);
                Err(NoSealingKey::NotTheHeld(Instead::Another))
            }
            Ok(None) => {
                self.hold(Held::DidNotRead);
                Err(NoSealingKey::WasThere)
            }
            Err(fault) => {
                self.hold(Held::DidNotRead);
                Err(NoSealingKey::Unread(fault))
            }
        }
    }

    /// Put `key` at the name through the temporary file, with the one rename that replaces nothing. `false` where a
    /// file is at the name already.
    fn place(&self, walk: &Walk, key: &SealKey) -> Result<bool, NoSealingKey> {
        let staged = match self.files.stage(walk, TEMPORARY, key.expose()) {
            Ok(staged) => staged,
            Err(failed) => {
                self.files.clean_up(walk, TEMPORARY);
                return Err(NoSealingKey::Unmade(failed));
            }
        };
        let renamed = self.files.before(Step::PlaceSeal).and_then(|()| {
            rustix::fs::renameat_with(
                &walk.leaf,
                TEMPORARY,
                &walk.leaf,
                NAME,
                RenameFlags::NOREPLACE,
            )
            .map_err(|errno| Failed::io(Step::PlaceSeal, &std::io::Error::from(errno)))?;
            self.files.after(Step::PlaceSeal)
        });
        let Err(failed) = renamed else {
            return Ok(true);
        };
        match self.files.took(walk, NAME, &staged) {
            Ok(true) => return Ok(true),
            Ok(false) => self.files.clean_up(walk, TEMPORARY),
            Err(_) => {
                self.hold(Held::DidNotRead);
                return Err(NoSealingKey::Unknown(failed));
            }
        }
        let is = |errno: &Errno| failed.cause == Cause::System(Some(errno.raw_os_error()));
        if is(&Errno::EXIST) {
            return Ok(false);
        }
        Err(match NO_EXCLUSIVE_RENAME.iter().any(is) {
            true => NoSealingKey::NoExclusiveRename,
            false => NoSealingKey::Unmade(failed),
        })
    }

    /// Read the file. Only a name that is not there is `None`.
    fn read(&self) -> Result<Option<Placed>, SealFault> {
        let walk = match self.files.walk(Leaf::Accounts, false) {
            Ok(Found::Walked(walk)) => walk,
            Ok(Found::Missing) => return Ok(None),
            Err(Failed {
                cause: Cause::Judged(fault),
                ..
            }) => return Err(SealFault::File(fault)),
            Err(_) => return Err(SealFault::File(SecretFault::DirectoryUnread)),
        };
        let unread = SealFault::File(SecretFault::Unread);
        self.files.before(Step::Read).map_err(|_| unread)?;
        let opened = rustix::fs::openat(&walk.leaf, NAME, READ_FLAGS, Mode::empty());
        let file = match opened {
            Ok(descriptor) => File::from(descriptor),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) if is_link(&walk.leaf, NAME) => {
                return Err(SealFault::File(SecretFault::Link));
            }
            Err(Errno::NXIO) => return Err(SealFault::File(SecretFault::NotAFile)),
            Err(_) => return Err(unread),
        };
        let metadata = file.metadata().map_err(|_| unread)?;
        judge_kept(
            metadata.file_type().is_file(),
            metadata.uid(),
            metadata.mode(),
            service(),
        )
        .map_err(SealFault::File)?;
        if metadata.nlink() > 1 {
            return Err(SealFault::File(SecretFault::HardLink));
        }
        let key = key_of(&file)?;
        Ok(Some(Placed { walk, file, key }))
    }
}

/// Whether [`remove`] can get to the key file: the path of the state root still names the one that `owner` holds,
/// and each directory above the file stands as the server makes it, or is not there. A command that removes the
/// second factors first asks here before it, so it does not end with the factors gone and the key in place. It
/// changes nothing.
///
/// # Errors
///
/// Why [`remove`] gives that error too.
pub fn removable(owner: &state::owner::Owner) -> Result<(), Failed> {
    Files::pinned(owner)?.walk(Leaf::Accounts, false).map(drop)
}

/// Take the key file away, for a command that removed every second factor first. `true` where a key was there.
///
/// No server runs beside it, because `owner` holds the state root. The file goes by its name alone and nothing
/// reads it, so one that gives no key goes too, and a link goes in place of the file that it names. The sync runs
/// also where no file was there: an earlier run can have stopped between its removal and its sync.
///
/// # Errors
///
/// Where a directory above the file does not stand as the server makes it, or where a removal or its sync failed.
/// The file can be there then.
pub fn remove(owner: &state::owner::Owner) -> Result<bool, Failed> {
    remove_of(&Files::pinned(owner)?)
}

fn remove_of(files: &Files) -> Result<bool, Failed> {
    let Found::Walked(walk) = files.walk(Leaf::Accounts, false)? else {
        return Ok(false);
    };
    files.remove_leftover(&walk, TEMPORARY)?;
    files.before(Step::Remove)?;
    let there = match rustix::fs::unlinkat(&walk.leaf, NAME, rustix::fs::AtFlags::empty()) {
        Ok(()) => true,
        Err(Errno::NOENT) => false,
        Err(errno) => return Err(Failed::io(Step::Remove, &std::io::Error::from(errno))),
    };
    files.after(Step::Remove)?;
    files.sync_chain(&walk)?;
    Ok(there)
}

/// The key that the open file holds now, from its first octet.
fn key_of(file: &File) -> Result<SealKey, SealFault> {
    // One octet more than a key, so a longer file shows itself.
    let mut octets = Zeroizing::new([0; SealKey::LEN + 1]);
    let mut length = 0;
    while length < octets.len() {
        match file.read_at(&mut octets[length..], length as u64) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SealFault::File(SecretFault::Unread)),
        }
    }
    if length != SealKey::LEN {
        return Err(SealFault::WrongLength);
    }
    SealKey::of_octets(&octets[..length]).ok_or(SealFault::Zero)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
