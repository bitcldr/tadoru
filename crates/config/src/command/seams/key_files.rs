//! The key files of the signed zones, as the command applier asks for them. `front` implements the
//! trait on the state root, because `config` writes nothing below `secrets/`.

use dns_proto::Name;
use signer::{KeyFile, KeyFileError, KeyFileId, KeyFileVerdict};
use tadoru_core::SecretFault;
use zone::ZoneId;

/// The files of `secrets/dnssec/<zone-id>/`: `keys.toml`, the next one, `keys.toml.next`, and the
/// retired ones, which nothing loads.
///
/// Each call runs on the thread of its caller and takes no lock. So the caller excludes each other
/// writer from its first look at a zone to its last sync: the server by the lock of the applier,
/// and a command by the lock of the state root with the server stopped. A person changes a file by
/// hand only with the server stopped. Without that, a change between a look and a rename is lost.
/// Where the file system has no rename that replaces nothing, this exclusion alone keeps a name free
/// between the look and the plain rename.
///
/// The identity of a file decides, and its revision never does. After `Unknown` the caller asks
/// [`KeyFiles::confirm`], or runs the same call again: each call can run twice.
pub trait KeyFiles: Send + Sync {
    /// The keys of `keys.toml`, or `None` where no file is there. [`KeyFileFault::verdict`] says
    /// what an error allows.
    fn read(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault>;

    /// What `keys.toml` is, from one open of it, or `None` where no file is there. So the identity is
    /// the one of the file that gave the keys or the fault, also where another file comes to the place.
    ///
    /// An error is of the file or of the way to it, and then nothing says which file it is. A content
    /// that gives no key is in [`KeyFileLook::keys`].
    fn look(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault>;

    /// The identity of `keys.toml`. It loads no key, so it works where a key does not load.
    fn current(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault>;

    /// The apex that the head of `keys.toml` names, or `None` where no file is there. It loads no
    /// key and asks for no zone, so it works for a directory whose zone is gone.
    fn apex(&self, zone: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault>;

    /// The identity of `keys.toml.next`, for a proof that needs it, and for the start, which asks
    /// each zone of [`KeyFiles::zones`].
    fn next(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault>;

    /// The keys of `keys.toml.next`, or `None` where no file is there. The file says its own apex,
    /// because it can be of another one than the zone that has the id now. An empty file holds no
    /// key, so it is damaged and not refused, whatever its mode is.
    fn read_next(&self, zone: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault>;

    /// Write `new` as `keys.toml.next`, and sync it and each directory above it. It decides
    /// nothing yet. It refuses a `new` of another zone than `apex` before it makes anything. It
    /// refuses where `keys.toml` is not `from`, and where a `keys.toml.next` is there, because that
    /// one can belong to an open decision.
    fn prepare(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        from: Option<KeyFileId>,
        new: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault>;

    /// Put `keys.toml.next`, which is `to`, in the place of `keys.toml`, which is `from`. Where an
    /// earlier call did that, this one only syncs.
    fn commit(&self, zone: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit;

    /// Which file stands, as a power cut leaves it: after a [`KeyCommit::Unknown`], at a start, and
    /// for a file that a restore keeps. Where it is `to`, this syncs the file and each directory
    /// above it up to the state root. It renames nothing. An error proves nothing, so the change is
    /// not settled.
    fn confirm(
        &self,
        zone: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault>;

    /// The revision of the next file of `zone`: one more than that of `keys.toml` and of each
    /// retired file, or [`KeyFileFault::LastRevision`].
    ///
    /// `leaves` is the identity of a damaged `keys.toml` that this change retires. Where that file
    /// gives no revision, it counts as 0. So the new file can have the revision that the damaged
    /// one had. Each fault that does not prove damage is an error as without `leaves`.
    fn next_revision(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        leaves: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault>;

    /// A free name for the retirement of `keys.toml`, which is `identity`. The caller records it
    /// before [`KeyFiles::retire`]. A file above [`KeyFile::MAX_OCTETS`] has no identity, so it
    /// gets no name here and stays until a person or a restore moves it.
    fn retired_name(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        identity: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault>;

    /// Rename `keys.toml`, which is `identity`, to the recorded `name`, and sync the file and the
    /// directory. Where an earlier call did the rename, this one only syncs.
    fn retire(&self, zone: &ZoneId, identity: KeyFileId, name: &RetiredName) -> KeyRetirement;

    /// Whether anything has the retired `name`, of any kind and any mode. Nothing is opened.
    fn is_retired_name_taken(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<bool, KeyFileFault>;

    /// The identity of the file with the retired `name`, or `None` where nothing has that name. It
    /// works as [`KeyFiles::current`] does.
    fn retired_as(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFileId>, KeyFileFault>;

    /// The keys of the file with the retired `name`, as [`KeyFiles::read_next`] gives those of its
    /// file, but for an empty one, whose wrong mode is refused.
    fn read_retired(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFile>, KeyFileFault>;

    /// Rename the file `identity`, which has the retired `name`, to `keys.toml`, where nothing has
    /// that name, and sync the file and the directory. Where an earlier call did the rename, this one
    /// only syncs. With [`KeyFileFault::Other`] this call moved nothing: another file is at
    /// `keys.toml`, or the file is at neither name. After each other error the caller asks again.
    fn put_back(
        &self,
        zone: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault>;

    /// The retired files of `zone`, by their names alone. No file is opened.
    fn retired(&self, zone: &ZoneId) -> Result<RetiredFiles, KeyFileFault>;

    /// Delete `keys.toml.next`, and say whether one was there. The caller knows that no open
    /// decision names it. `Ok` says that no power cut brings it back.
    fn discard(&self, zone: &ZoneId) -> Result<bool, KeyFileFault>;

    /// The zones that can have key files, in order: each name in `secrets/dnssec/` that is a zone
    /// id. No name is opened, so one can be of something else than a directory of keys, and the
    /// calls on that zone refuse it.
    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault>;
}

/// Opens the key files, for a caller that needs them seldom. An error says nothing of the files.
pub type OpenKeyFiles = dyn Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync;

/// What [`KeyFiles::look`] found at `keys.toml`.
pub struct KeyFileLook {
    pub identity: KeyFileId,
    /// The keys, or why the content gives none for the zone that was asked for.
    pub keys: Result<KeyFile, KeyFileError>,
    /// The apex that the file names, where it names one.
    pub apex: Option<Name<'static>>,
}

/// How [`KeyFiles::commit`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCommit {
    /// The new file is in place, and a power cut keeps it.
    Written,
    /// The new file is not in place. With [`KeyFileFault::Other`], `keys.toml` or
    /// `keys.toml.next` is not the file that the caller named.
    NotWritten(KeyFileFault),
    /// The new file can be in place or not, or a power cut can still change that.
    Unknown(KeyFileFault),
}

/// Which file [`KeyFiles::confirm`] found at `keys.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStand {
    /// The new one.
    To,
    /// The one of before, or none where there was none.
    From,
    /// A third one, or none where there was one.
    Other,
}

/// How [`KeyFiles::retire`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRetirement {
    /// The file has the retired name, and a power cut keeps that.
    Done,
    /// No file has either name, and a power cut keeps that.
    Missing,
    /// This call moved nothing and cannot finish the retirement. With [`KeyFileFault::NameTaken`],
    /// something else has the retired name. With each other fault but [`KeyFileFault::Step`], the
    /// file at `keys.toml` is refused or is not the one of `identity`. Where nothing is at
    /// `keys.toml`, that is the file at the retired name, which can be the retired one with a wrong
    /// mode, a wrong owner or a second name. The same call gives the same answer until a person
    /// acts.
    NotRetired(KeyFileFault),
    /// The file can have either name, or a power cut can still change that. Only a look, a read, a
    /// sync or a directory that failed gives this.
    Unknown(KeyFileFault),
}

/// Why a call on the key files did not do its work. Nothing of a file is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileFault {
    /// A step of the file system, in words, with the code of the system.
    #[error("{step}{}", code.map(|code| format!(" (os error {code})")).unwrap_or_default())]
    Step {
        step: &'static str,
        code: Option<i32>,
    },
    /// A file or a directory with the wrong kind, owner or mode. It is not read.
    #[error("a key file was refused: {0}")]
    Refused(SecretFault),
    #[error("a key file was refused: it has a second name, a hard link")]
    Linked,
    #[error("the directory of the keys of the zone has its name in another case")]
    Spelling,
    #[error("the key file is not the one that this change starts from or makes")]
    Other,
    #[error("another key file has the name for the retired one")]
    NameTaken,
    #[error("a prepared key file of another change is there")]
    NextThere,
    #[error("the directory of the keys holds too many names")]
    TooManyNames,
    #[error("a key file of the zone has the last revision")]
    LastRevision,
    #[error(transparent)]
    Content(#[from] KeyFileError),
}

impl KeyFileFault {
    /// The most names that a list of a directory of the keys reads.
    pub const MOST_NAMES: usize = 20_000;

    /// The step of a state root whose path names another directory than the one that is locked.
    pub const ROOT_MOVED: &str = "the state root is not the directory that this process locked";

    /// What the fault says of the file: damaged only where its octets prove that.
    pub fn verdict(self) -> KeyFileVerdict {
        match self {
            Self::Content(error) => KeyFileVerdict::of(&Err(error)),
            _ => KeyFileVerdict::Keep,
        }
    }
}

/// What [`KeyFiles::retired`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetiredFiles {
    /// The [`Self::SHOWN`] with the highest revision, the highest first. Those with no revision
    /// come last.
    pub names: Vec<RetiredName>,
    /// How many there are.
    pub total: usize,
}

impl RetiredFiles {
    /// The most names that an answer has.
    pub const SHOWN: usize = 20;

    /// The answer for `names`, in any order.
    pub fn of(mut names: Vec<RetiredName>) -> Self {
        // In one revision a longer name has a higher number.
        let order = |name: &RetiredName| (name.revision(), name.0.len(), name.0.clone());
        names.sort_by_cached_key(|name| std::cmp::Reverse(order(name)));
        let total = names.len();
        names.truncate(Self::SHOWN);
        Self { names, total }
    }
}

/// The name of a key file that nothing loads, in the directory of its zone:
/// `keys.retired-<revision>.toml`, `keys.retired-<revision>-<n>.toml` with `n` from 2 on where
/// that name is taken, or `keys.toml.damaged-<n>` for a file that gives no revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredName(String);

impl RetiredName {
    /// The last `n` of a name.
    pub const MAX: u16 = 9999;

    /// The name number `n`, from 1 to [`Self::MAX`], for a file of `revision`, which a key file can
    /// have. `None` outside these bounds.
    pub fn of(revision: Option<u64>, n: u16) -> Option<Self> {
        let legal = |revision| (1..=KeyFile::MAX_REVISION).contains(&revision);
        if !(1..=Self::MAX).contains(&n) || !revision.is_none_or(legal) {
            return None;
        }
        Some(Self(match (revision, n) {
            (Some(revision), 1) => format!("keys.retired-{revision}.toml"),
            (Some(revision), n) => format!("keys.retired-{revision}-{n}.toml"),
            (None, n) => format!("keys.toml.damaged-{n}"),
        }))
    }

    /// Reads a name as [`Self::of`] writes it, such as one of a decision record.
    pub fn new(name: &str) -> Option<Self> {
        let (revision, n) = match name.strip_prefix("keys.toml.damaged-") {
            Some(n) => (None, n.parse().ok()?),
            None => {
                let numbers = name.strip_prefix("keys.retired-")?.strip_suffix(".toml")?;
                let (revision, n) = numbers.split_once('-').unwrap_or((numbers, "1"));
                (Some(revision.parse().ok()?), n.parse().ok()?)
            }
        };
        // This refuses each other spelling of the numbers.
        Self::of(revision, n).filter(|read| read.0 == name)
    }

    /// The revision in the name.
    pub fn revision(&self) -> Option<u64> {
        let numbers = self.0.strip_prefix("keys.retired-")?;
        let end = numbers.find(['-', '.'])?;
        numbers[..end].parse().ok()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Each name that `of` writes reads back, with its revision, and is one name of a file. Break:
    /// a bound of `new` alone.
    #[test]
    fn a_name_reads_back() {
        for revision in [None, Some(1), Some(42), Some(KeyFile::MAX_REVISION)] {
            for n in [0, RetiredName::MAX + 1] {
                assert_eq!(RetiredName::of(revision, n), None);
            }
            for n in [1, 2, 10, RetiredName::MAX] {
                let name = RetiredName::of(revision, n).unwrap();
                assert_eq!(RetiredName::new(name.as_str()), Some(name.clone()));
                assert_eq!(name.revision(), revision);
                assert!(!name.as_str().contains('/') && name.as_str().len() <= 128);
            }
        }
        for revision in [0, KeyFile::MAX_REVISION + 1, u64::MAX] {
            assert_eq!(RetiredName::of(Some(revision), 1), None);
        }
        for (revision, n, name) in [
            (Some(3), 1, "keys.retired-3.toml"),
            (Some(3), 2, "keys.retired-3-2.toml"),
            (None, 1, "keys.toml.damaged-1"),
        ] {
            assert_eq!(RetiredName::of(revision, n).unwrap().as_str(), name);
        }
    }

    /// Break: take each text with the right start.
    #[test]
    fn another_name_is_refused() {
        for name in [
            "",
            "keys.toml",
            "keys.toml.next",
            "keys.retired-.toml",
            "keys.retired-3",
            "keys.retired-03.toml",
            "keys.retired-+3.toml",
            "keys.retired-3-1.toml",
            "keys.retired-3-0.toml",
            "keys.retired-3-02.toml",
            "keys.retired-3-10000.toml",
            "keys.retired-3-2-2.toml",
            "keys.retired-3.toml/x",
            "keys.retired-3/../x.toml",
            "../keys.retired-3.toml",
            "keys.retired-0.toml",
            "keys.retired-9223372036854775808.toml",
            "keys.retired-18446744073709551616.toml",
            "keys.retired-3.toml\0",
            "keys.toml.damaged-",
            "keys.toml.damaged-0",
            "keys.toml.damaged-01",
            "keys.toml.damaged-10000",
        ] {
            assert_eq!(RetiredName::new(name), None, "{name:?}");
        }
    }

    /// Break: sort by the text of the name, or count what is shown.
    #[test]
    fn the_highest_retired_files_are_shown_and_all_are_counted() {
        let name = |revision, n| RetiredName::of(revision, n).unwrap();
        let few = [
            name(Some(9), 1),
            name(None, 2),
            name(Some(10), 9),
            name(None, 10),
            name(Some(10), 1),
            name(Some(10), 10),
        ];
        let found = RetiredFiles::of(few.to_vec());
        let shown: Vec<_> = found.names.iter().map(RetiredName::as_str).collect();
        assert_eq!(
            shown,
            [
                "keys.retired-10-10.toml",
                "keys.retired-10-9.toml",
                "keys.retired-10.toml",
                "keys.retired-9.toml",
                "keys.toml.damaged-10",
                "keys.toml.damaged-2",
            ]
        );
        assert_eq!(found.total, 6);
        let many = RetiredFiles::of((1..=25).map(|revision| name(Some(revision), 1)).collect());
        assert_eq!((many.names.len(), many.total), (RetiredFiles::SHOWN, 25));
        assert_eq!(many.names.last(), Some(&name(Some(6), 1)));
        assert_eq!(RetiredFiles::of(Vec::new()), RetiredFiles::default());
    }

    /// Only the octets of a file prove that it is damaged. Break: call each fault damage.
    #[test]
    fn a_fault_of_the_disk_is_no_damage() {
        let step = KeyFileFault::Step {
            step: "x",
            code: Some(5),
        };
        assert_eq!(step.to_string(), "x (os error 5)");
        for (fault, verdict) in [
            (KeyFileError::NotTheForm.into(), KeyFileVerdict::Damaged),
            (KeyFileError::TooLarge.into(), KeyFileVerdict::Damaged),
            (KeyFileError::Version.into(), KeyFileVerdict::Keep),
            (KeyFileError::OtherApex.into(), KeyFileVerdict::Keep),
            (
                KeyFileFault::Refused(SecretFault::WrongMode),
                KeyFileVerdict::Keep,
            ),
            (step, KeyFileVerdict::Keep),
            (KeyFileFault::Other, KeyFileVerdict::Keep),
            (KeyFileFault::Linked, KeyFileVerdict::Keep),
        ] {
            assert_eq!(fault.verdict(), verdict, "{fault}");
        }
    }
}
