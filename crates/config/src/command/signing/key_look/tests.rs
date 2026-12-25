//! Each thing that can stand at the key file of a target, against what the target then does.

use std::cell::Cell;
use std::sync::Mutex;

use signer::{KeyFile, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey};

use super::*;
use crate::command::{KeyCommit, KeyRetirement, RetiredName};

pub(in crate::command::signing) type Look<T> = Result<Option<T>, KeyFileFault>;

const FROM: KeyFileId = KeyFileId::from_octets([1; 32]);
const TO: KeyFileId = KeyFileId::from_octets([2; 32]);
const THIRD: KeyFileId = KeyFileId::from_octets([3; 32]);
const DISK: KeyFileFault = KeyFileFault::Step {
    step: "a look",
    code: Some(5),
};

thread_local! {
    /// How often a commit of [`Answers`] was asked for in this thread.
    pub(in crate::command::signing) static COMMITS: Cell<u32> = const { Cell::new(0) };
}

/// Key files that give the answers of a test, and take no write.
pub(in crate::command::signing) struct Answers {
    current: Look<KeyFileId>,
    next: Look<KeyFileId>,
    /// The fault of a whole read, or `None` for a file that reads.
    read: Option<KeyFileFault>,
    confirm: Result<KeyStand, KeyFileFault>,
    /// The answer of a commit, which changes no other answer.
    pub(in crate::command::signing) commit: KeyCommit,
    /// How often the whole file was read.
    reads: Mutex<Cell<u32>>,
}

/// `current` and `next` as given, and each other look works.
pub(in crate::command::signing) fn answers(
    current: Look<KeyFileId>,
    next: Look<KeyFileId>,
) -> Answers {
    Answers {
        current,
        next,
        read: None,
        confirm: Ok(KeyStand::To),
        commit: KeyCommit::Unknown(DISK),
        reads: Mutex::default(),
    }
}

/// Another key file that reads is in place.
pub(in crate::command::signing) fn another() -> Answers {
    answers(Ok(Some(THIRD)), Ok(None))
}

/// A look that the disk failed.
pub(in crate::command::signing) fn disk_fault() -> KeyFileFault {
    DISK
}

fn apex() -> Name<'static> {
    Name::from_text("corp.test").unwrap()
}

impl KeyFiles for Answers {
    fn read(&self, _: &ZoneId, apex: &Name<'_>) -> Look<KeyFile> {
        let reads = self.reads.lock().unwrap();
        reads.set(reads.get() + 1);
        if let Some(fault) = self.read {
            return Err(fault);
        }
        let key = StoredKey::generate(
            NewKeyAlgorithm::Ed25519,
            KeyRole::Csk,
            RolloverState::Active,
        );
        let file = KeyFile::new(
            1,
            apex,
            SigningAlgorithm::Ed25519,
            signer::KeyMode::Csk,
            vec![key.unwrap()],
        );
        Ok(Some(file.unwrap()))
    }
    fn current(&self, _: &ZoneId) -> Look<KeyFileId> {
        self.current
    }
    fn apex(&self, _: &ZoneId) -> Look<Name<'static>> {
        panic!("a look asks for no other apex")
    }
    fn next(&self, _: &ZoneId) -> Look<KeyFileId> {
        self.next
    }
    fn confirm(
        &self,
        _: &ZoneId,
        _: Option<KeyFileId>,
        _: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        self.confirm
    }
    fn prepare(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
        _: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        panic!("a look prepares nothing")
    }
    fn commit(&self, _: &ZoneId, _: Option<KeyFileId>, _: KeyFileId) -> KeyCommit {
        COMMITS.with(|commits| commits.set(commits.get() + 1));
        self.commit
    }
    fn next_revision(&self, _: &ZoneId, _: &Name<'_>) -> Result<u64, KeyFileFault> {
        panic!("a look makes no file")
    }
    fn retired_name(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        panic!("a look retires nothing")
    }
    fn retire(&self, _: &ZoneId, _: KeyFileId, _: &RetiredName) -> KeyRetirement {
        panic!("a look retires nothing")
    }
    fn discard(&self, _: &ZoneId) -> Result<bool, KeyFileFault> {
        panic!("a look deletes nothing")
    }
    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        panic!("a look asks for one zone")
    }
}

fn seen(files: &Answers, from: Option<KeyFileId>) -> KeyLook {
    look(files, &ZoneId::new("corp").unwrap(), &apex(), from, TO)
}

/// A key that does not change, one that does, and a first one.
const FROMS: [Option<KeyFileId>; 3] = [Some(TO), Some(FROM), None];

/// Breaks: the file of after counts before its sync, and an answer of the sync that says another
/// file counts as there.
#[test]
fn the_file_of_after_is_there_once_it_is_synced() {
    for from in FROMS {
        let mut files = answers(Ok(Some(TO)), Ok(None));
        assert_eq!(seen(&files, from), KeyLook::There);
        files.confirm = Err(DISK);
        assert_eq!(seen(&files, from), KeyLook::Failed(DISK));
        for other in [KeyStand::From, KeyStand::Other] {
            files.confirm = Ok(other);
            assert_eq!(seen(&files, from), KeyLook::Failed(KeyFileFault::Other));
        }
        assert_eq!(files.reads.lock().unwrap().get(), 0);
    }
}

/// Breaks: the prepared file is not compared, a fault of the disk counts as a missing file, and a
/// prepared file of a later build holds the zone, though its own file is in place.
#[test]
fn the_file_of_before_fits_only_beside_the_prepared_one_of_after() {
    use KeyConflict::{Missing, NotPrepared, OtherPrepared};
    let version = KeyFileFault::Content(KeyFileError::Version);
    for (from, absent) in [(Some(FROM), NotPrepared), (None, Missing)] {
        for (next, look) in [
            (Ok(Some(TO)), KeyLook::Fits),
            (Ok(None), KeyLook::Conflict(absent)),
            (Ok(Some(THIRD)), KeyLook::Conflict(OtherPrepared)),
            (Err(version), KeyLook::Conflict(OtherPrepared)),
            (Err(KeyFileFault::Linked), KeyLook::Conflict(OtherPrepared)),
            (Err(DISK), KeyLook::Failed(DISK)),
        ] {
            assert_eq!(seen(&answers(Ok(from), next), from), look, "{next:?}");
        }
    }
    assert!(
        ![Missing, NotPrepared, OtherPrepared]
            .iter()
            .any(|why| why.holds())
    );
}

/// A key file that went is a conflict, also for a key that does not change. Break: the key is
/// looked at only where it changes.
#[test]
fn a_missing_file_is_a_conflict() {
    for from in [Some(TO), Some(FROM)] {
        for next in [Ok(None), Ok(Some(TO)), Err(DISK)] {
            let missing = KeyLook::Conflict(KeyConflict::Missing);
            assert_eq!(seen(&answers(Ok(None), next), from), missing);
        }
    }
}

/// A file that no side names is read whole, and what it is says if the zone is held. Breaks: a
/// damaged file counts as other keys, and a file that a later look can read counts as a conflict.
#[test]
fn another_file_is_judged_by_a_whole_read() {
    let content = KeyFileFault::Content;
    for from in FROMS {
        let mut files = answers(Ok(Some(THIRD)), Ok(Some(TO)));
        let another = KeyLook::Conflict(KeyConflict::Another);
        assert_eq!(seen(&files, from), another);
        assert!(KeyConflict::Another.holds());
        for (fault, holds) in [
            (content(KeyFileError::OtherApex), true),
            (content(KeyFileError::Version), true),
            (content(KeyFileError::NotTheForm), false),
            (content(KeyFileError::Tag), false),
        ] {
            files.read = Some(fault);
            let why = KeyConflict::Refused(fault);
            assert_eq!(seen(&files, from), KeyLook::Conflict(why), "{fault}");
            assert_eq!(why.holds(), holds, "{fault}");
        }
        let unread = content(KeyFileError::Unread(std::io::ErrorKind::Other));
        for fault in [DISK, unread] {
            files.read = Some(fault);
            assert_eq!(seen(&files, from), KeyLook::Failed(fault), "{fault}");
        }
    }
}

/// The first look can fail with no identity. A file above the limit is damaged, and a refused one
/// waits for a person, so neither is tried for ever. A fault of a directory says nothing of the file
/// behind it. Breaks: each error of the first look is one of the disk; a directory that is refused
/// counts as a file that is.
#[test]
fn a_fault_of_the_first_look_is_judged_by_its_kind() {
    let content = KeyFileFault::Content;
    let conflicts = [
        (content(KeyFileError::TooLarge), false),
        (content(KeyFileError::Version), true),
        (KeyFileFault::Refused(SecretFault::WrongMode), false),
        (KeyFileFault::Refused(SecretFault::Link), false),
        (KeyFileFault::Linked, false),
        (KeyFileFault::Spelling, false),
        (KeyFileFault::TooManyNames, false),
    ];
    let unread = content(KeyFileError::Unread(std::io::ErrorKind::Other));
    let refused = KeyFileFault::Refused;
    let failures = [
        DISK,
        unread,
        refused(SecretFault::Unread),
        refused(SecretFault::DirectoryUnread),
        refused(SecretFault::DirectoryLink),
        refused(SecretFault::DirectoryNotADirectory),
        refused(SecretFault::DirectoryWrongOwner),
        refused(SecretFault::DirectoryWrongMode),
    ];
    for from in FROMS {
        for (fault, holds) in conflicts {
            let why = KeyConflict::Refused(fault);
            let files = answers(Err(fault), Ok(Some(TO)));
            assert_eq!(seen(&files, from), KeyLook::Conflict(why), "{fault}");
            assert_eq!(why.holds(), holds, "{fault}");
        }
        for fault in failures {
            let files = answers(Err(fault), Ok(Some(TO)));
            assert_eq!(seen(&files, from), KeyLook::Failed(fault), "{fault}");
        }
    }
}
