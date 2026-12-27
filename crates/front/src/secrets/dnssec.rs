//! The key files of the signed zones, `secrets/dnssec/<zone-id>/` under the state root: the
//! [`KeyFiles`] of the command applier.
//!
//! The calls run on the thread of the applier, and send nothing to the secret task. That task
//! waits for the applier in a change of `tls_pkcs12_password`, so an ask to it from here can wait
//! with no end. For the same reason nothing here takes `prune.lock`.
//!
//! Each step opens relative to the descriptor of the directory above it, with no link followed, and
//! judges the descriptor that it opened. No octet of a key is here: `signer` reads and writes the
//! content on a descriptor. The syncs are those of [`File`], which flush the cache of the device on
//! macOS too.

use std::fs::File;
use std::io::{self, Seek as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::sync::Arc;

use config::command::{
    KeyCommit, KeyFileFault, KeyFileLook, KeyFiles, KeyRetirement, KeyStand, RetiredFiles,
    RetiredName,
};
use dns_proto::Name;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;
use signer::{KeyFile, KeyFileError, KeyFileId, KeyFileVerdict};
use tadoru_core::SecretFault;
use zone::ZoneId;

use super::files::{Cause, Failed, Files, READ_FLAGS, Step, judge, judge_kept, service};

const KEYS: &str = "keys.toml";
const NEXT: &str = "keys.toml.next";

const SECRETS: &str = "secrets";
const DNSSEC: &str = "dnssec";
const WRONG_MODE: KeyFileFault = KeyFileFault::Refused(SecretFault::DirectoryWrongMode);

/// The most names that a list reads. The retired files of a zone stay with no end.
const MOST_NAMES: usize = KeyFileFault::MOST_NAMES;

/// The codes of a file system that has no rename with [`RenameFlags::NOREPLACE`], as NFS, some FUSE
/// file systems and older ZFS, and of a filter of system calls that refuses it. A plain rename that
/// is not permitted either gives its own error.
const NO_EXCLUSIVE_RENAME: [Errno; 5] = [
    Errno::INVAL,
    Errno::NOSYS,
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::PERM,
];

/// The key files of the state root that this process locked. It holds the lock, so no other process
/// takes the state root while this can write.
pub struct DnssecFiles {
    files: Files,
    _owner: Arc<state::owner::Owner>,
}

impl DnssecFiles {
    /// The key files of the state root of `owner`, whatever its path names later.
    pub fn of(owner: Arc<state::owner::Owner>) -> Result<Self, Failed> {
        let path = owner.path().parent().unwrap_or(owner.path());
        let root = File::open(path).map_err(|error| Failed::io(Step::OpenRoot, &error))?;
        let found = root
            .metadata()
            .map_err(|error| Failed::io(Step::OpenRoot, &error))?;
        if (found.dev(), found.ino()) != owner.root() {
            return Err(Failed {
                step: Step::RootMoved,
                cause: Cause::System(None),
            });
        }
        Ok(Self {
            files: Files::at(OwnedFd::from(root)),
            _owner: owner,
        })
    }

    /// [`DnssecFiles::of`] for a caller that opens the files only where a step needs them.
    pub fn opener(
        owner: Arc<state::owner::Owner>,
    ) -> impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static {
        move || Ok(Box::new(Self::of(Arc::clone(&owner))?))
    }

    /// The work of one step between its two points of a test.
    fn step<T>(&self, step: Step, work: impl FnOnce() -> io::Result<T>) -> Result<T, Failed> {
        self.files.before(step)?;
        let done = work().map_err(|error| Failed::io(step, &error))?;
        self.files.after(step)?;
        Ok(done)
    }

    /// The state root, `secrets/`, `secrets/dnssec/`, and the directory of `zone` where one is
    /// given, up to the first one that is missing. With `create`, a missing one is made.
    fn walk(&self, zone: Option<&ZoneId>, create: bool) -> Result<Walk, KeyFileFault> {
        self.walk_by(zone, |above, name, _| {
            Ok(self.files.directory(above, name, create)?)
        })
    }

    /// [`DnssecFiles::walk`] for the question whether a key file can be there at all. It ends at the
    /// first name that can have none below it.
    fn walk_to_keys(&self, zone: Option<&ZoneId>) -> Result<Walk, KeyFileFault> {
        self.walk_by(zone, |above, name, is_top| {
            self.directory_of_keys(above, name, is_top)
        })
    }

    fn walk_by(
        &self,
        zone: Option<&ZoneId>,
        directory: impl Fn(&OwnedFd, &str, bool) -> Result<Option<OwnedFd>, KeyFileFault>,
    ) -> Result<Walk, KeyFileFault> {
        let mut above = self.files.open_root()?;
        let mut opened = Vec::with_capacity(4);
        let names = [SECRETS, DNSSEC];
        for name in names.into_iter().chain(zone.map(ZoneId::as_str)) {
            // The first name is that of `secrets/`. A zone can have the same name as its id.
            let below = directory(&above, name, opened.is_empty())?;
            opened.push(File::from(above));
            match below {
                Some(below) => above = below,
                None => return Ok(Walk(opened)),
            }
        }
        opened.push(File::from(above));
        let walk = Walk(opened);
        if let (Some(id), [_, _, dnssec, directory]) = (zone, walk.0.as_slice()) {
            self.spelled(dnssec, id.as_str(), directory)?;
        }
        Ok(walk)
    }

    /// The directory `name` of a look for key files, or `None` where no key file can be below that
    /// name: nothing or a regular file is there, or it is the top `secrets/` (`is_top`), its mode is
    /// wrong, and nothing in it is named `dnssec`. Each step asks the same `above` or the descriptor
    /// that it judged, so another entry that takes the name between two steps is a fault and never
    /// such an answer.
    fn directory_of_keys(
        &self,
        above: &OwnedFd,
        name: &str,
        is_top: bool,
    ) -> Result<Option<OwnedFd>, KeyFileFault> {
        let Some(looked) = self.look(above, name)? else {
            return Ok(None);
        };
        if FileType::from_raw_mode(looked.st_mode) == FileType::RegularFile {
            return Ok(None);
        }
        let opened = self.files.open_directory(above, name, false)?;
        let Some((directory, found)) =
            opened.filter(|(_, found)| identity(&looked) == (found.dev(), found.ino()))
        else {
            let gone = io::Error::from(io::ErrorKind::NotFound);
            return Err(Failed::io(Step::OpenDirectory, &gone).into());
        };
        match judge(&found).map_err(KeyFileFault::from) {
            Err(WRONG_MODE) if is_top && self.look(&directory, DNSSEC)?.is_none() => Ok(None),
            judged => judged.map(|()| Some(directory)),
        }
    }

    /// Refuse a `directory` that a file system with no regard to case found under another spelling
    /// than `name`: a list of `above` leaves it out, so its files would have no owner. It reads the
    /// names one by one up to `name`, so a directory of many names stops no zone.
    fn spelled(&self, above: &File, name: &str, directory: &File) -> Result<(), KeyFileFault> {
        let other = name.to_ascii_uppercase();
        let Some(found) = self.look(above, &other)?.filter(|_| other != name) else {
            return Ok(());
        };
        let metadata = directory
            .metadata()
            .map_err(|error| Failed::io(Step::LookKeys, &error))?;
        if identity(&found) != (metadata.dev(), metadata.ino()) {
            return Ok(());
        }
        let stored = self.step(Step::ListKeys, || {
            for entry in rustix::fs::Dir::read_from(above)? {
                if entry?.file_name().to_bytes() == name.as_bytes() {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        match stored {
            true => Ok(()),
            false => Err(KeyFileFault::Spelling),
        }
    }

    /// What is at `name`, with no open and no link followed.
    fn look(&self, directory: impl AsFd, name: &str) -> Result<Option<Stat>, KeyFileFault> {
        self.files.before(Step::LookKeys)?;
        match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => Ok(Some(found)),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(Failed::io(Step::LookKeys, &errno.into()).into()),
        }
    }

    /// Sync the lowest directory of `walk`: that of the zone, or the one whose sync proves that the
    /// next one is missing.
    fn sync_lowest(&self, walk: &Walk) -> Result<(), Failed> {
        match walk.steps().next_back() {
            Some((directory, step)) => self.step(step, || directory.sync_all()),
            None => Ok(()),
        }
    }

    /// Open the file `name`. Its kind and the count of its names are known before the open, because
    /// the open of a device can wait or act. So are its owner and its mode: the open of a file that
    /// nobody can read fails as a disk does, and that would never end. The descriptor must be the
    /// file that was looked at, and is judged too.
    fn open(&self, zone: &File, name: &str) -> Result<Option<File>, KeyFileFault> {
        self.open_with(zone, name, KeyFileFault::Refused(SecretFault::WrongMode))
    }

    /// [`DnssecFiles::open`], where an empty file with a wrong mode is the fault `empty`.
    fn open_with(
        &self,
        zone: &File,
        name: &str,
        empty: KeyFileFault,
    ) -> Result<Option<File>, KeyFileFault> {
        let Some(looked) = self.look(zone, name)? else {
            return Ok(None);
        };
        match FileType::from_raw_mode(looked.st_mode) {
            FileType::RegularFile if looked.st_nlink == 1 => {}
            FileType::RegularFile => return Err(KeyFileFault::Linked),
            FileType::Symlink => return Err(KeyFileFault::Refused(SecretFault::Link)),
            _ => return Err(KeyFileFault::Refused(SecretFault::NotAFile)),
        }
        let judge = |owner, mode, is_empty| match judge_kept(true, owner, mode, service()) {
            Err(SecretFault::WrongMode) if is_empty => Err(empty),
            judged => judged.map_err(KeyFileFault::Refused),
        };
        // Its type is narrower on macOS.
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(looked.st_mode);
        judge(looked.st_uid, mode, looked.st_size == 0)?;
        let failed = |error| Failed::io(Step::Read, &error);
        self.files.before(Step::Read)?;
        let file = rustix::fs::openat(zone, name, READ_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(|errno| failed(errno.into()))?;
        let found = file.metadata().map_err(failed)?;
        if identity(&looked) != (found.dev(), found.ino()) {
            return Err(failed(io::ErrorKind::NotFound.into()).into());
        }
        judge(found.uid(), found.mode(), found.len() == 0)?;
        match found.nlink() {
            1 => Ok(Some(file)),
            _ => Err(KeyFileFault::Linked),
        }
    }

    /// The keys of the file `name` of `zone`, which says its own apex. An empty file with a wrong
    /// mode is the fault `empty`.
    fn read_own(
        &self,
        zone: &ZoneId,
        name: &str,
        empty: KeyFileFault,
    ) -> Result<Option<KeyFile>, KeyFileFault> {
        let walk = self.walk_to_keys(Some(zone))?;
        let file = match walk.zone() {
            Some(directory) => self.open_with(directory, name, empty)?,
            None => None,
        };
        let Some(mut file) = file else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut file)?;
        self.step(Step::Read, || file.rewind())?;
        Ok(Some(KeyFile::read_from(&apex, &mut file)?))
    }

    /// Open `keys.toml` of `zone`, or `None` where no file is there.
    fn open_keys(&self, zone: &ZoneId) -> Result<Option<File>, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        match walk.zone() {
            Some(directory) => self.open(directory, KEYS),
            None => Ok(None),
        }
    }

    /// Open the file `name` and read its identity.
    fn identify(&self, zone: &File, name: &str) -> Result<Option<Kept>, KeyFileFault> {
        let Some(mut file) = self.open(zone, name)? else {
            return Ok(None);
        };
        let identity = KeyFileId::read_from(&mut file)?;
        Ok(Some(Kept { file, identity }))
    }

    /// The identity of the file `name` of `zone`.
    fn identity(&self, zone: &ZoneId, name: &str) -> Result<Option<KeyFileId>, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let kept = match walk.zone() {
            Some(directory) => self.identify(directory, name)?,
            None => None,
        };
        Ok(kept.map(|kept| kept.identity))
    }

    /// Rename `from`, which is `file`, to `to`. Without `replace`, it never goes over a file: where
    /// the file system has no such rename, a look finds the name free, and the exclusion of each
    /// other writer keeps it free for the plain rename. The error of a rename can lie, so a look
    /// after each one says whether `file` moved. The inner `Err` says that nothing moved, and the
    /// outer error that a look at the name failed.
    fn rename(
        &self,
        step: Step,
        zone: &File,
        (from, to): (&str, &str),
        replace: bool,
        file: &File,
    ) -> Result<Result<(), Failed>, KeyFileFault> {
        let flags = match replace {
            true => RenameFlags::empty(),
            false => RenameFlags::NOREPLACE,
        };
        let renamed = self.step(step, || {
            Ok(rustix::fs::renameat_with(zone, from, zone, to, flags)?)
        });
        let Err(mut failed) = renamed else {
            return Ok(Ok(()));
        };
        let mut found = self.look(zone, to)?;
        let no_exclusive = !replace && is(failed, &NO_EXCLUSIVE_RENAME);
        if no_exclusive && found.is_none() {
            let plain = self.step(Step::RenameKeys, || {
                Ok(rustix::fs::renameat(zone, from, zone, to)?)
            });
            match plain {
                Ok(()) => return Ok(Ok(())),
                Err(error) => failed = error,
            }
            found = self.look(zone, to)?;
        }
        let source = file
            .metadata()
            .map_err(|error| Failed::io(Step::LookKeys, &error))?;
        Ok(match found {
            Some(found) if identity(&found) == (source.dev(), source.ino()) => Ok(()),
            Some(_) if no_exclusive => Err(Failed::io(step, &Errno::EXIST.into())),
            _ => Err(failed),
        })
    }

    /// The names in `directory` that `take` takes. It refuses more than [`MOST_NAMES`].
    fn list<T>(
        &self,
        directory: &File,
        take: impl Fn(&str) -> Option<T>,
    ) -> Result<Vec<T>, KeyFileFault> {
        let listed = self.step(Step::ListKeys, || {
            let mut taken = Vec::new();
            // The two dots are not counted.
            for (at, entry) in rustix::fs::Dir::read_from(directory)?.enumerate() {
                if at >= MOST_NAMES + 2 {
                    return Ok(None);
                }
                taken.extend(entry?.file_name().to_str().ok().and_then(&take));
            }
            Ok(Some(taken))
        })?;
        listed.ok_or(KeyFileFault::TooManyNames)
    }

    /// Write `new` to `next`, which this process made, and sync it and the directories of `walk`,
    /// also those that an earlier call made.
    fn fill(&self, walk: &Walk, next: &File, new: &KeyFile) -> Result<(), Failed> {
        self.step(Step::Write, || {
            // The umask can only narrow it.
            rustix::fs::fchmod(next, Mode::from_raw_mode(0o600))?;
            new.write_to(next).map_err(|error| match error {
                signer::WriteError::Failed(error) => error,
                error => io::Error::other(error),
            })
        })?;
        self.step(Step::SyncFile, || next.sync_all())?;
        self.sync_directories(walk)
    }

    /// Sync each directory of `walk`, from the lowest one up to the state root.
    fn sync_directories(&self, walk: &Walk) -> Result<(), Failed> {
        walk.steps()
            .rev()
            .try_for_each(|(directory, step)| self.step(step, || directory.sync_all()))
    }

    fn try_commit(
        &self,
        zone: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyCommit, KeyFileFault> {
        const OTHER: KeyCommit = KeyCommit::NotWritten(KeyFileFault::Other);
        let walk = self.walk(Some(zone), false)?;
        let Some(directory) = walk.zone() else {
            return Ok(OTHER);
        };
        let current = self.identify(directory, KEYS)?;
        let file = match current {
            Some(current) if current.identity == to => current.file,
            current if current.as_ref().map(|current| current.identity) != from => {
                return Ok(OTHER);
            }
            _ => {
                let next = self.identify(directory, NEXT)?;
                let Some(next) = next.filter(|next| next.identity == to) else {
                    return Ok(OTHER);
                };
                let names = (NEXT, KEYS);
                let renamed = self.rename(
                    Step::CommitKeys,
                    directory,
                    names,
                    from.is_some(),
                    &next.file,
                )?;
                match renamed {
                    Ok(()) => next.file,
                    Err(failed) if is(failed, &[Errno::EXIST]) => return Ok(OTHER),
                    Err(failed) => return Ok(KeyCommit::NotWritten(failed.into())),
                }
            }
        };
        self.step(Step::SyncKeys, || file.sync_all())?;
        self.sync_lowest(&walk)?;
        Ok(KeyCommit::Written)
    }

    fn try_retire(
        &self,
        zone: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<KeyRetirement, KeyFileFault> {
        const TAKEN: KeyRetirement = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
        let walk = self.walk(Some(zone), false)?;
        let Some(directory) = walk.zone() else {
            self.sync_lowest(&walk)?;
            return Ok(KeyRetirement::Missing);
        };
        let current = match self.identify(directory, KEYS) {
            Err(fault) if is_of_the_file(fault) => return Ok(KeyRetirement::NotRetired(fault)),
            current => current?,
        };
        let retired = match current {
            Some(current) if current.identity != identity => {
                return Ok(KeyRetirement::NotRetired(KeyFileFault::Other));
            }
            Some(current) => {
                if self.look(directory, name.as_str())?.is_some() {
                    return Ok(TAKEN);
                }
                let names = (KEYS, name.as_str());
                match self.rename(Step::RetireKeys, directory, names, false, &current.file)? {
                    Ok(()) => Some(current),
                    Err(failed) if is(failed, &[Errno::EXIST]) => return Ok(TAKEN),
                    Err(failed) => return Ok(KeyRetirement::NotRetired(failed.into())),
                }
            }
            None => match self.identify(directory, name.as_str()) {
                // It can be the retired file, so the fault is told and not a taken name.
                Err(
                    fault @ (KeyFileFault::Linked
                    | KeyFileFault::Refused(
                        SecretFault::WrongMode | SecretFault::WrongOwner,
                    )),
                ) => return Ok(KeyRetirement::NotRetired(fault)),
                Err(fault) if is_of_the_file(fault) => return Ok(TAKEN),
                Ok(Some(retired)) if retired.identity != identity => return Ok(TAKEN),
                retired => retired?,
            },
        };
        // The file too: a person can have put it there with no sync.
        if let Some(retired) = &retired {
            self.step(Step::SyncKeys, || retired.file.sync_all())?;
        }
        // Also for a missing file: without it, a power cut can bring a removed file back.
        self.sync_lowest(&walk)?;
        Ok(match retired {
            Some(_) => KeyRetirement::Done,
            None => KeyRetirement::Missing,
        })
    }
}

impl KeyFiles for DnssecFiles {
    fn read(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        self.open_keys(zone)?
            .map(|mut file| KeyFile::read_from(apex, &mut file).map_err(KeyFileFault::Content))
            .transpose()
    }

    fn look(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        let Some(mut file) = self.open_keys(zone)? else {
            return Ok(None);
        };
        let identity = KeyFileId::read_from(&mut file)?;
        self.step(Step::Read, || file.rewind())?;
        let keys = KeyFile::read_from(apex, &mut file);
        self.step(Step::Read, || file.rewind())?;
        Ok(Some(KeyFileLook {
            identity,
            keys,
            apex: KeyFile::apex_of(&mut file).ok(),
        }))
    }

    fn current(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.identity(zone, KEYS)
    }

    fn apex(&self, zone: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        let walk = self.walk_to_keys(Some(zone))?;
        let file = match walk.zone() {
            Some(directory) => self.open(directory, KEYS)?,
            None => None,
        };
        file.map(|mut file| KeyFile::apex_of(&mut file).map_err(KeyFileFault::Content))
            .transpose()
    }

    fn next(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.identity(zone, NEXT)
    }

    fn read_next(&self, zone: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        // A stop between the create and the change of the mode leaves an empty file, which can have
        // the mode that the umask gave. No key was in it, whatever its mode is.
        self.read_own(zone, NEXT, KeyFileError::NotTheForm.into())
    }

    fn prepare(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        from: Option<KeyFileId>,
        new: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        if new.apex() != apex {
            return Err(KeyFileError::OtherApex.into());
        }
        let walk = self.walk(Some(zone), true)?;
        // The walk made each directory, so a missing one went again since.
        let directory = walk.zone().ok_or(KeyFileFault::Other)?;
        let current = self.identify(directory, KEYS)?;
        if current.map(|current| current.identity) != from {
            return Err(KeyFileFault::Other);
        }
        let made = self.step(Step::Create, || {
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mode = Mode::from_raw_mode(0o600);
            Ok(File::from(rustix::fs::openat(
                directory, NEXT, flags, mode,
            )?))
        });
        // After an error here the file can be that of another change, so it stays.
        let next = made.map_err(|failed| match is(failed, &[Errno::EXIST]) {
            true => KeyFileFault::NextThere,
            false => failed.into(),
        })?;
        if let Err(failed) = self.fill(&walk, &next, new) {
            // Best effort: a file that stays decides nothing. A start removes it where a row of the ledger
            // names its change, and else a later change of the keys says that it is there.
            let _ = self.step(Step::CleanUp, || {
                Ok(rustix::fs::unlinkat(directory, NEXT, AtFlags::empty())?)
            });
            return Err(failed.into());
        }
        Ok(new.identity())
    }

    fn commit(&self, zone: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        self.try_commit(zone, from, to)
            .unwrap_or_else(KeyCommit::Unknown)
    }

    fn confirm(
        &self,
        zone: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let current = match walk.zone() {
            Some(directory) => self.identify(directory, KEYS)?,
            None => None,
        };
        let stand = match current {
            Some(current) if current.identity == to => {
                self.step(Step::SyncKeys, || current.file.sync_all())?;
                // Each directory: a call before can have made them and stopped before their syncs.
                self.sync_directories(&walk)?;
                return Ok(KeyStand::To);
            }
            current if current.as_ref().map(|current| current.identity) == from => KeyStand::From,
            _ => KeyStand::Other,
        };
        self.sync_lowest(&walk)?;
        Ok(stand)
    }

    fn next_revision(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        leaves: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let Some(directory) = walk.zone() else {
            return Ok(1);
        };
        let current = match self.open(directory, KEYS)? {
            Some(mut file) => match KeyFile::revision_of(apex, &mut file) {
                Ok(revision) => revision,
                Err(error) => {
                    let fault = KeyFileFault::from(error);
                    if leaves.is_none() || fault.verdict() != KeyFileVerdict::Damaged {
                        return Err(fault);
                    }
                    self.step(Step::Read, || file.rewind())?;
                    if leaves != Some(KeyFileId::read_from(&mut file)?) {
                        return Err(fault);
                    }
                    0
                }
            },
            None => 0,
        };
        let revision = |name: &str| RetiredName::new(name)?.revision();
        let retired = self.list(directory, revision)?;
        match retired.into_iter().fold(current, u64::max) {
            KeyFile::MAX_REVISION.. => Err(KeyFileFault::LastRevision),
            highest => Ok(highest + 1),
        }
    }

    fn retired_name(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        identity: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let directory = walk.zone().ok_or(KeyFileFault::Other)?;
        let current = self.identify(directory, KEYS)?;
        let mut current = current
            .filter(|current| current.identity == identity)
            .ok_or(KeyFileFault::Other)?;
        self.step(Step::Read, || current.file.rewind())?;
        let revision = match KeyFile::revision_of(apex, &mut current.file) {
            Ok(revision) => Some(revision),
            Err(error) => match KeyFileFault::from(error) {
                fault if fault.verdict() == KeyFileVerdict::Damaged => None,
                fault => return Err(fault),
            },
        };
        for n in 1..=RetiredName::MAX {
            let name = RetiredName::of(revision, n).ok_or(KeyFileFault::LastRevision)?;
            if self.look(directory, name.as_str())?.is_none() {
                return Ok(name);
            }
        }
        Err(KeyFileFault::TooManyNames)
    }

    fn retire(&self, zone: &ZoneId, identity: KeyFileId, name: &RetiredName) -> KeyRetirement {
        self.try_retire(zone, identity, name)
            .unwrap_or_else(KeyRetirement::Unknown)
    }

    fn is_retired_name_taken(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<bool, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        match walk.zone() {
            Some(directory) => Ok(self.look(directory, name.as_str())?.is_some()),
            None => Ok(false),
        }
    }

    fn retired_as(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.identity(zone, name.as_str())
    }

    fn read_retired(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFile>, KeyFileFault> {
        self.read_own(
            zone,
            name.as_str(),
            KeyFileFault::Refused(SecretFault::WrongMode),
        )
    }

    fn put_back(
        &self,
        zone: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let directory = walk.zone().ok_or(KeyFileFault::Other)?;
        let is_it = |kept: &Kept| kept.identity == identity;
        let file = match self.identify(directory, KEYS)? {
            Some(current) if is_it(&current) => current.file,
            Some(_) => return Err(KeyFileFault::Other),
            None => {
                let retired = self.identify(directory, name.as_str())?;
                let retired = retired.filter(is_it).ok_or(KeyFileFault::Other)?;
                let names = (name.as_str(), KEYS);
                match self.rename(Step::ReturnKeys, directory, names, false, &retired.file)? {
                    Ok(()) => retired.file,
                    Err(failed) if is(failed, &[Errno::EXIST]) => return Err(KeyFileFault::Other),
                    Err(failed) => return Err(failed.into()),
                }
            }
        };
        self.step(Step::SyncKeys, || file.sync_all())?;
        self.sync_lowest(&walk)?;
        Ok(())
    }

    fn retired(&self, zone: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let names = match walk.zone() {
            Some(directory) => self.list(directory, RetiredName::new)?,
            None => Vec::new(),
        };
        Ok(RetiredFiles::of(names))
    }

    fn discard(&self, zone: &ZoneId) -> Result<bool, KeyFileFault> {
        let walk = self.walk(Some(zone), false)?;
        let removed = match walk.zone() {
            Some(directory) => self.step(Step::DiscardKeys, || {
                match rustix::fs::unlinkat(directory, NEXT, AtFlags::empty()) {
                    Ok(()) => Ok(true),
                    Err(Errno::NOENT) => Ok(false),
                    Err(errno) => Err(errno.into()),
                }
            })?,
            None => false,
        };
        // Also where nothing was there: an earlier call can have removed it with no sync.
        self.sync_lowest(&walk)?;
        Ok(removed)
    }

    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        let walk = self.walk_to_keys(None)?;
        let mut zones = match walk.0.as_slice() {
            [_, _, dnssec] => self.list(dnssec, |name| ZoneId::new(name).ok())?,
            _ => Vec::new(),
        };
        zones.sort();
        Ok(zones)
    }
}

/// The directories of a call, from the state root down. The last one is that of the zone where all
/// four are there.
struct Walk(Vec<File>);

impl Walk {
    fn zone(&self) -> Option<&File> {
        self.0.get(3)
    }

    /// Each directory with the step of its sync.
    fn steps(&self) -> impl DoubleEndedIterator<Item = (&File, Step)> {
        let steps = [
            Step::SyncRoot,
            Step::SyncSecrets,
            Step::SyncDnssec,
            Step::SyncZone,
        ];
        self.0.iter().zip(steps)
    }
}

/// A file that was read, and its identity.
struct Kept {
    file: File,
    identity: KeyFileId,
}

/// Whether a step failed with one of `codes`.
fn is(failed: Failed, codes: &[Errno]) -> bool {
    (codes.iter()).any(|code| failed.cause == Cause::System(Some(code.raw_os_error())))
}

/// The device and the inode of a look.
// The widths differ between systems, so the casts are not needless everywhere.
#[allow(clippy::unnecessary_cast)]
fn identity(found: &Stat) -> (u64, u64) {
    (found.st_dev as u64, found.st_ino as u64)
}

/// Whether a fault of [`DnssecFiles::identify`] comes from what is at the name, so the same call
/// gives it again until a person acts: a file that is refused, or one that is too long for an
/// identity. A step that failed says nothing of the file.
fn is_of_the_file(fault: KeyFileFault) -> bool {
    match fault {
        KeyFileFault::Refused(_) | KeyFileFault::Linked => true,
        KeyFileFault::Content(error) => !matches!(error, KeyFileError::Unread(_)),
        _ => false,
    }
}

impl From<Failed> for KeyFileFault {
    fn from(failed: Failed) -> Self {
        match failed.cause {
            Cause::System(code) => Self::Step {
                step: failed.step.words(),
                code,
            },
            Cause::Judged(fault) => Self::Refused(fault),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
