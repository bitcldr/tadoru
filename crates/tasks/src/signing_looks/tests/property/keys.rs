//! The key files of one zone in the memory, and the cut of the process that a test makes at one of
//! its writes.

use std::collections::BTreeMap;

use config::command::{
    KeyCommit, KeyFileFault, KeyFileLook, KeyFiles, KeyRetirement, KeyStand, RetiredFiles,
    RetiredName,
};
use signer::KeyFileId;

use super::*;

const CURRENT: &str = "keys.toml";
const NEXT: &str = "keys.toml.next";

/// When the process dies. Nothing that it does after that reaches the disk.
#[derive(Default)]
pub(super) struct Cut {
    /// The number of points that it still passes, plus one. 0 is no cut.
    left: AtomicUsize,
    dead: AtomicBool,
    /// The same for a write that fails while the process goes on.
    fails: AtomicUsize,
    /// Each write after that one fails too.
    goes_on: AtomicBool,
    /// The process dies right after the next new key file gets its place.
    at_move: AtomicBool,
}

impl Cut {
    pub(super) fn after(&self, points: usize) {
        self.left.store(points + 1, Ordering::SeqCst);
    }

    /// The process dies right after the next new key file gets its place.
    pub(super) fn after_the_move(&self) {
        self.at_move.store(true, Ordering::SeqCst);
    }

    /// The new key file has its place.
    fn moved(&self) {
        if self.at_move.load(Ordering::SeqCst) {
            self.after(0);
        }
        self.stops();
    }

    pub(super) fn fail_after(&self, writes: usize) {
        self.fails.store(writes + 1, Ordering::SeqCst);
    }

    /// Each write fails after the next `writes` ones, until [`Self::heal`].
    pub(super) fn fail_from(&self, writes: usize) {
        self.goes_on.store(true, Ordering::SeqCst);
        self.fail_after(writes);
    }

    /// No write fails any more, and the process does not die.
    pub(super) fn heal(&self) {
        self.goes_on.store(false, Ordering::SeqCst);
        self.fails.store(0, Ordering::SeqCst);
        self.left.store(0, Ordering::SeqCst);
    }

    /// Whether no write ends from now on.
    pub(super) fn fails_on(&self) -> bool {
        self.goes_on.load(Ordering::SeqCst) && self.fails.load(Ordering::SeqCst) == 1
    }

    /// Whether this write fails.
    pub(super) fn fails(&self) -> bool {
        let left = self.fails.load(Ordering::SeqCst);
        if left != 1 || !self.goes_on.load(Ordering::SeqCst) {
            self.fails.store(left.saturating_sub(1), Ordering::SeqCst);
        }
        left == 1
    }

    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    /// One point at which the process can die. It says whether the process is dead.
    pub(super) fn passes(&self) -> bool {
        let left = self.left.load(Ordering::SeqCst);
        self.left.store(left.saturating_sub(1), Ordering::SeqCst);
        if left == 1 {
            self.dead.store(true, Ordering::SeqCst);
        }
        self.is_dead()
    }

    /// The same inside of a step, which ends there. No hook of a panic runs.
    fn stops(&self) {
        if self.passes() {
            std::panic::resume_unwind(Box::new("the cut of the test"));
        }
    }
}

type Names = BTreeMap<String, Vec<u8>>;

/// The files. A clone is the same disk with another process on it.
#[derive(Clone)]
pub(super) struct Keys {
    names: Arc<Mutex<Names>>,
    cut: Arc<Cut>,
}

fn octets_of(file: &KeyFile) -> Vec<u8> {
    let at = tempfile::NamedTempFile::new().unwrap();
    file.write_to(at.as_file()).unwrap();
    std::fs::read(at.path()).unwrap()
}

impl Keys {
    pub(super) fn new(file: &KeyFile) -> Self {
        let names = BTreeMap::from([(String::from(CURRENT), octets_of(file))]);
        Self {
            names: Arc::new(Mutex::new(names)),
            cut: Arc::default(),
        }
    }

    pub(super) fn of_process(&self, cut: &Arc<Cut>) -> Self {
        Self {
            names: Arc::clone(&self.names),
            cut: Arc::clone(cut),
        }
    }

    fn names(&self) -> std::sync::MutexGuard<'_, Names> {
        self.names.lock().unwrap()
    }

    fn octets(&self, name: &str) -> Option<Vec<u8>> {
        self.names().get(name).cloned()
    }

    fn identity(&self, name: &str) -> Option<KeyFileId> {
        let octets = self.octets(name)?;
        Some(KeyFileId::read_from(&mut octets.as_slice()).unwrap())
    }

    fn file(&self, name: &str) -> Option<KeyFile> {
        let octets = self.octets(name)?;
        let apex = KeyFile::apex_of(&mut octets.as_slice()).unwrap();
        Some(KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap())
    }

    /// The identity of the key file in place, `None` while an old one has gone and no new one came.
    pub(super) fn current_identity(&self) -> Option<KeyFileId> {
        self.identity(CURRENT)
    }

    /// The key file in place.
    pub(super) fn current_file(&self) -> KeyFile {
        self.file(CURRENT).unwrap()
    }

    fn rename(&self, from: &str, to: &str) {
        let mut names = self.names();
        let octets = names.remove(from).unwrap();
        names.insert(String::from(to), octets);
    }
}

impl KeyFiles for Keys {
    fn read(&self, _: &ZoneId, _: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        Ok(self.file(CURRENT))
    }

    fn look(&self, _: &ZoneId, _: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        Ok(self.file(CURRENT).map(|file| KeyFileLook {
            identity: file.identity(),
            apex: Some(file.apex().clone().into_owned()),
            keys: Ok(file),
        }))
    }

    fn current(&self, _: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        Ok(self.identity(CURRENT))
    }

    fn apex(&self, _: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        let file = self.file(CURRENT);
        Ok(file.map(|file| file.apex().clone().into_owned()))
    }

    fn next(&self, _: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        Ok(self.identity(NEXT))
    }

    fn read_next(&self, _: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        Ok(self.file(NEXT))
    }

    fn prepare(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        from: Option<KeyFileId>,
        new: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        self.cut.stops();
        if self.identity(CURRENT) != from {
            return Err(KeyFileFault::Other);
        }
        if self.octets(NEXT).is_some() {
            return Err(KeyFileFault::NextThere);
        }
        self.names().insert(String::from(NEXT), octets_of(new));
        self.cut.stops();
        Ok(new.identity())
    }

    fn commit(&self, _: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        self.cut.stops();
        if self.identity(CURRENT) != Some(to) {
            if self.identity(CURRENT) != from || self.identity(NEXT) != Some(to) {
                return KeyCommit::NotWritten(KeyFileFault::Other);
            }
            self.rename(NEXT, CURRENT);
        }
        self.cut.moved();
        KeyCommit::Written
    }

    fn confirm(
        &self,
        _: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        Ok(match self.identity(CURRENT) {
            Some(current) if current == to => KeyStand::To,
            current if current == from => KeyStand::From,
            _ => KeyStand::Other,
        })
    }

    fn next_revision(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        let names = self.names();
        let retired = (names.keys()).filter_map(|name| RetiredName::new(name)?.revision());
        let highest = retired.max().unwrap_or(0);
        drop(names);
        Ok(highest.max(self.file(CURRENT).map_or(0, |file| file.revision())) + 1)
    }

    fn retired_name(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        let revision = self.file(CURRENT).map(|file| file.revision());
        let mut names = (1..).filter_map(|n| RetiredName::of(revision, n));
        let free = names.find(|name| self.octets(name.as_str()).is_none());
        Ok(free.unwrap())
    }

    fn retire(&self, _: &ZoneId, identity: KeyFileId, name: &RetiredName) -> KeyRetirement {
        self.cut.stops();
        if self.identity(name.as_str()) == Some(identity) {
            return KeyRetirement::Done;
        }
        if self.identity(CURRENT) != Some(identity) {
            return KeyRetirement::NotRetired(KeyFileFault::Other);
        }
        self.rename(CURRENT, name.as_str());
        self.cut.stops();
        KeyRetirement::Done
    }

    fn is_retired_name_taken(&self, _: &ZoneId, name: &RetiredName) -> Result<bool, KeyFileFault> {
        Ok(self.octets(name.as_str()).is_some())
    }

    fn retired_as(
        &self,
        _: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFileId>, KeyFileFault> {
        Ok(self.identity(name.as_str()))
    }

    fn read_retired(
        &self,
        _: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFile>, KeyFileFault> {
        Ok(self.file(name.as_str()))
    }

    fn put_back(
        &self,
        _: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault> {
        if self.identity(CURRENT).is_none() && self.identity(name.as_str()) == Some(identity) {
            self.rename(name.as_str(), CURRENT);
        }
        match self.identity(CURRENT) == Some(identity) {
            true => Ok(()),
            false => Err(KeyFileFault::Other),
        }
    }

    fn retired(&self, _: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        let names = self.names();
        let names = names.keys().filter_map(|name| RetiredName::new(name));
        Ok(RetiredFiles::of(names.collect()))
    }

    fn discard(&self, _: &ZoneId) -> Result<bool, KeyFileFault> {
        Ok(self.names().remove(NEXT).is_some())
    }

    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        Ok(vec![super::zone_id()])
    }
}
