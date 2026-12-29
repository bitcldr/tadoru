//! The key files of the zones, on a real directory. The points of [`Step`] cut and fail each step.

use std::collections::BTreeSet;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use signer::{
    KeyFileError, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey,
};
use state::owner::Owner;

use super::*;
use crate::secrets::files::hooks::{INJECTED, When};
use crate::secrets::hold::tests::Task;

#[cfg(debug_assertions)]
mod import;
mod put_back;
#[cfg(debug_assertions)]
mod rollover;
mod route;
#[cfg(debug_assertions)]
mod turn_on;

/// A look at a name, and the open of the file that is there.
const FILE: [Step; 2] = [Step::LookKeys, Step::Read];
/// What makes a change of a name durable.
const SYNCED: [Step; 2] = [Step::SyncKeys, Step::SyncZone];
/// What a system or a file system with no rename that keeps a taken name can say. The tests name each
/// one, so a code that the module leaves out fails here.
const NO_RENAME: [Errno; 5] = [
    Errno::INVAL,
    Errno::NOSYS,
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::PERM,
];
const PREPARE: [Step; 7] = [
    Step::Create,
    Step::Write,
    Step::SyncFile,
    Step::SyncZone,
    Step::SyncDnssec,
    Step::SyncSecrets,
    Step::SyncRoot,
];

struct Case {
    owner: Arc<Owner>,
    files: DnssecFiles,
    zone: ZoneId,
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let owner = Arc::new(state::owner::testing::take(dir.path()).unwrap());
        Self {
            files: DnssecFiles::of(owner.clone()).unwrap(),
            owner,
            zone: ZoneId::new("home").unwrap(),
            dir,
        }
    }

    /// A case with a first file of `revision` in place.
    fn with(revision: u64) -> (Self, KeyFileId) {
        let case = Self::new();
        let identity = case.put(None, revision);
        (case, identity)
    }

    /// Put a new file of `revision` in the place of `from`.
    fn put(&self, from: Option<KeyFileId>, revision: u64) -> KeyFileId {
        let to = self.prepare(from, revision).unwrap();
        assert_eq!(self.files.commit(&self.zone, from, to), KeyCommit::Written);
        to
    }

    fn prepare(&self, from: Option<KeyFileId>, revision: u64) -> Result<KeyFileId, KeyFileFault> {
        self.files
            .prepare(&self.zone, &apex(), from, &keys(revision))
    }

    fn commit(&self, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        self.files.commit(&self.zone, from, to)
    }

    fn confirm(&self, from: Option<KeyFileId>, to: KeyFileId) -> Result<KeyStand, KeyFileFault> {
        self.files.confirm(&self.zone, from, to)
    }

    fn retired_name(&self, identity: KeyFileId) -> Result<RetiredName, KeyFileFault> {
        self.files.retired_name(&self.zone, &apex(), identity)
    }

    fn retire(&self, identity: KeyFileId, name: &RetiredName) -> KeyRetirement {
        self.files.retire(&self.zone, identity, name)
    }

    fn current(&self) -> Option<KeyFileId> {
        self.files.current(&self.zone).unwrap()
    }

    fn next(&self) -> Option<KeyFileId> {
        self.files.next(&self.zone).unwrap()
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join("secrets/dnssec/home").join(name)
    }

    /// Put `text` at `name`, of mode 0600.
    fn place(&self, name: &str, text: &[u8]) {
        std::fs::write(self.at(name), text).unwrap();
        set_mode(&self.at(name), 0o600);
    }

    /// The names in the directory of the zone.
    fn names(&self) -> BTreeSet<String> {
        std::fs::read_dir(self.at(""))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// As a start after a cut: no fault, and nothing kept from the call before.
    fn restart(&mut self) {
        self.files = DnssecFiles::of(self.owner.clone()).unwrap();
    }

    fn fail(&self, step: Step, when: When) {
        self.files.files.faults.fail(step, when);
    }

    /// Fail the step at `cut`, counted from the next one.
    fn cut(&self, cut: Cut) {
        self.clear();
        self.files.files.faults.fail_at(cut.at, cut.when);
    }

    /// Each point of a failure in `work`, which runs once with none.
    fn cuts(&self, work: impl FnOnce(&Self)) -> Vec<Cut> {
        self.clear();
        work(self);
        let cut = |at, step, when| Cut { at, step, when };
        (self.seen().into_iter().enumerate())
            .flat_map(|(at, step)| {
                let after = !matches!(
                    step,
                    Step::OpenRoot | Step::OpenDirectory | Step::LookKeys | Step::Read
                );
                [
                    Some(cut(at, step, When::Before)),
                    after.then(|| cut(at, step, When::After)),
                ]
            })
            .flatten()
            .collect()
    }

    /// Whether the volume finds the directory of the zone in another case too.
    fn folds(&self) -> bool {
        self.dir.path().join("secrets/dnssec/HOME").exists()
    }

    /// The look for another spelling. Where the volume folds case, it reads the stored names.
    fn spelling(&self) -> Vec<Step> {
        let mut steps = vec![Step::LookKeys];
        steps.extend(self.folds().then_some(Step::ListKeys));
        steps
    }

    /// Each call opens these first where the directories are there.
    fn walk(&self) -> Vec<Step> {
        let mut steps = vec![Step::OpenRoot];
        steps.extend([Step::OpenDirectory; 3]);
        steps.extend(self.spelling());
        steps
    }

    fn clear(&self) {
        self.files.files.faults.clear();
    }

    fn seen(&self) -> Vec<Step> {
        self.files.files.faults.seen()
    }
}

/// One point of a failure: the number of the step in its call, and the side of it.
#[derive(Clone, Copy, Debug)]
struct Cut {
    at: usize,
    step: Step,
    when: When,
}

fn retired(revision: u64, n: u16) -> RetiredName {
    RetiredName::of(Some(revision), n).unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("example.org.").unwrap()
}

/// A file of one new Ed25519 key.
fn keys(revision: u64) -> KeyFile {
    keys_of(&apex(), revision)
}

fn keys_of(apex: &Name<'_>, revision: u64) -> KeyFile {
    let key = StoredKey::generate(
        NewKeyAlgorithm::Ed25519,
        KeyRole::Csk,
        RolloverState::Active,
    )
    .unwrap();
    KeyFile::new(
        revision,
        apex,
        SigningAlgorithm::Ed25519,
        KeyMode::Csk,
        vec![key],
    )
    .unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// `work` on another thread, which must end in ten seconds.
fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    answer
        .recv_timeout(Duration::from_secs(10))
        .expect("the call ends in ten seconds")
}

/// Break: a directory of 0755, a file of 0644, or a commit that leaves the next file.
#[test]
fn a_first_key_and_a_change_are_written() {
    let case = Case::new();
    let read = |case: &Case| case.files.read(&case.zone, &apex()).unwrap();
    assert!(read(&case).is_none());
    assert_eq!((case.current(), case.next()), (None, None));
    assert_eq!(case.files.zones(), Ok(Vec::new()));
    assert!(!case.dir.path().join("secrets").exists());

    let first = case.prepare(None, 1).unwrap();
    assert_eq!((case.current(), case.next()), (None, Some(first)));
    assert_eq!(mode(&case.at(NEXT)), 0o600);
    for directory in ["secrets", "secrets/dnssec", "secrets/dnssec/home"] {
        assert_eq!(mode(&case.dir.path().join(directory)), 0o700, "{directory}");
    }
    assert_eq!(case.commit(None, first), KeyCommit::Written);
    assert_eq!((case.current(), case.next()), (Some(first), None));
    assert_eq!(read(&case).unwrap().identity(), first);
    assert_eq!(case.files.zones(), Ok(vec![case.zone.clone()]));

    let second = case.put(Some(first), 2);
    assert_eq!(read(&case).unwrap().revision(), 2);
    assert_eq!(case.current(), Some(second));
    assert_eq!(case.names(), BTreeSet::from([String::from(KEYS)]));
}

/// The steps of each call, by hand, so a step with no point of a test fails here. The second
/// `prepare` syncs each directory again, because the entry of one that an earlier call made can be
/// lost, and the second `commit` and `retire` sync again. Break: sync a directory only where the
/// call made it, or answer `Written` or `Done` with no sync where an earlier call did the rename.
#[test]
fn each_call_has_its_steps() {
    let case = Case::new();
    let new = keys(1);
    let to = new.identity();
    let prepare = || case.files.prepare(&case.zone, &apex(), None, &new);
    assert_eq!(prepare(), Ok(to));
    let made = [
        Step::OpenDirectory,
        Step::MakeDirectory,
        Step::OpenDirectory,
    ];
    let absent = &[Step::LookKeys][..];
    let seen = case.seen();
    let first = [
        &[Step::OpenRoot][..],
        &made,
        &made,
        &made,
        &case.spelling(),
        absent,
        &PREPARE,
    ]
    .concat();
    assert_eq!(seen, first);
    assert_eq!(case.files.discard(&case.zone), Ok(true));

    let check = |work: &dyn Fn(), after: &[&[Step]]| {
        case.clear();
        work();
        assert_eq!(case.seen(), [case.walk(), after.concat()].concat());
    };
    check(&|| assert_eq!(prepare(), Ok(to)), &[absent, &PREPARE]);
    let commit = || assert_eq!(case.commit(None, to), KeyCommit::Written);
    check(&commit, &[absent, &FILE, &[Step::CommitKeys], &SYNCED]);
    check(&commit, &[&FILE, &SYNCED]);
    let confirm = || assert_eq!(case.confirm(None, to), Ok(KeyStand::To));
    let above = [Step::SyncDnssec, Step::SyncSecrets, Step::SyncRoot];
    check(&confirm, &[&FILE, &SYNCED, &above]);
    let name = case.retired_name(to).unwrap();
    let retire = || assert_eq!(case.retire(to, &name), KeyRetirement::Done);
    check(&retire, &[&FILE, absent, &[Step::RetireKeys], &SYNCED]);
    check(&retire, &[absent, &FILE, &SYNCED]);
    let discard = || assert_eq!(case.files.discard(&case.zone), Ok(false));
    check(&discard, &[&[Step::DiscardKeys, Step::SyncZone]]);
}

/// A `prepare` that fails at any step changes no key, and the same change goes through after it,
/// also where the directories were not there. Where the clean-up fails too, the file stays for a
/// `discard`. Break: leave out the clean-up, or refuse a directory that an earlier call
/// made.
#[test]
fn a_prepare_that_fails_changes_no_key() {
    for (first, clean) in [(true, true), (true, false), (false, true), (false, false)] {
        let start = || match first {
            true => (Case::new(), None),
            false => {
                let (case, identity) = Case::with(1);
                (case, Some(identity))
            }
        };
        let (case, from) = start();
        for cut in case.cuts(|case| assert!(case.prepare(from, 2).is_ok())) {
            let (mut case, from) = start();
            case.cut(cut);
            if !clean {
                case.fail(Step::CleanUp, When::Before);
            }
            let step = cut.step.words();
            let code = Some(INJECTED);
            let failed = Err(KeyFileFault::Step { step, code });
            assert_eq!(case.prepare(from, 2), failed, "{cut:?}");
            case.restart();
            assert_eq!(case.current(), from, "{cut:?}");
            let left = case.at(NEXT).exists();
            let made = matches!((cut.step, cut.when), (Step::Create, When::After));
            assert!(!left || !clean || made, "{cut:?}");
            if left {
                assert_eq!(case.prepare(from, 2), Err(KeyFileFault::NextThere));
            }
            assert_eq!(case.files.discard(&case.zone), Ok(left));
            case.put(from, 2);
        }
    }
}

/// A file of another zone is refused before anything is made. Break: leave out the compare.
#[test]
fn a_file_of_another_zone_is_not_prepared() {
    let foreign = keys_of(&Name::from_text("example.com.").unwrap(), 2);
    let refused = Err(KeyFileFault::Content(KeyFileError::OtherApex));
    let case = Case::new();
    let prepare = |case: &Case, from| case.files.prepare(&case.zone, &apex(), from, &foreign);
    assert_eq!(prepare(&case, None), refused);
    assert!(!case.dir.path().join("secrets").exists());
    let (case, first) = Case::with(1);
    assert_eq!(prepare(&case, Some(first)), refused);
    assert_eq!((case.current(), case.next()), (Some(first), None));
}

/// A commit that fails at any step says only what is true on the disk, and the same call after a
/// restart ends it. Break: call each failure `NotWritten`, take a failed look at the next file as
/// no file, or leave out the look after the rename.
#[test]
fn a_commit_that_fails_tells_the_truth() {
    for first in [true, false] {
        let start = || {
            let case = Case::new();
            let from = (!first).then(|| case.put(None, 1));
            let to = case.prepare(from, 2).unwrap();
            (case, from, to)
        };
        let (case, from, to) = start();
        for cut in case.cuts(|case| assert_eq!(case.commit(from, to), KeyCommit::Written)) {
            let (mut case, from, to) = start();
            case.cut(cut);
            let committed = case.commit(from, to);
            case.restart();
            let there = case.current();
            let expected = match (cut.step, cut.when) {
                (Step::CommitKeys, When::Before) => {
                    assert_eq!(there, from);
                    matches!(committed, KeyCommit::NotWritten(_))
                }
                // The rename took, and its error lied.
                (Step::CommitKeys, When::After) => {
                    assert_eq!(there, Some(to));
                    committed == KeyCommit::Written
                }
                _ => matches!(committed, KeyCommit::Unknown(_)),
            };
            assert!(expected, "{cut:?}: {committed:?}");
            let stand = match there == from {
                true => KeyStand::From,
                false => KeyStand::To,
            };
            assert_eq!(case.confirm(from, to), Ok(stand));
            assert_eq!(case.commit(from, to), KeyCommit::Written);
            assert_eq!((case.current(), case.next()), (Some(to), None));
        }
    }
}

/// A file system with no rename that replaces nothing: a first key and a retirement end, and a name
/// that is taken stays as it is. Break: leave out the second way, its look, or one of the codes.
#[test]
fn a_missing_exclusive_rename_has_a_second_way() {
    for code in NO_RENAME.map(|code| code.raw_os_error()) {
        let refuse = |case: &Case| {
            for step in [Step::CommitKeys, Step::RetireKeys] {
                case.files.files.faults.fail_with(step, When::Before, code);
            }
        };
        let case = Case::new();
        let to = case.prepare(None, 1).unwrap();
        refuse(&case);
        let path = case.at(KEYS);
        let late = move || std::fs::write(path, "x").unwrap();
        case.files.files.faults.before_step(Step::CommitKeys, late);
        assert_eq!(
            case.commit(None, to),
            KeyCommit::NotWritten(KeyFileFault::Other)
        );
        assert_eq!(std::fs::read(case.at(KEYS)).unwrap(), b"x");
        std::fs::remove_file(case.at(KEYS)).unwrap();
        assert_eq!(case.commit(None, to), KeyCommit::Written);

        let name = case.retired_name(to).unwrap();
        let path = case.at(name.as_str());
        let late = move || std::fs::write(path, "x").unwrap();
        case.files.files.faults.before_step(Step::RetireKeys, late);
        let taken = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
        assert_eq!(case.retire(to, &name), taken);
        assert_eq!(std::fs::read(case.at(name.as_str())).unwrap(), b"x");
        std::fs::remove_file(case.at(name.as_str())).unwrap();
        // The plain rename that fails, and the one whose error lies.
        case.fail(Step::RenameKeys, When::Before);
        assert!(matches!(
            case.retire(to, &name),
            KeyRetirement::NotRetired(_)
        ));
        case.clear();
        refuse(&case);
        case.fail(Step::RenameKeys, When::After);
        assert_eq!(case.retire(to, &name), KeyRetirement::Done);
        assert_eq!(case.names(), BTreeSet::from([name.as_str().to_owned()]));
    }
}

/// A code of "no such rename" from one that did its work: the file moved, so the call goes on to its
/// syncs. Break: take what is at the name as another file before the compare.
#[test]
fn an_exclusive_rename_whose_error_lies_took() {
    for code in NO_RENAME.map(|code| code.raw_os_error()) {
        let case = Case::new();
        let to = case.prepare(None, 1).unwrap();
        let lie = |step| {
            case.clear();
            case.files.files.faults.fail_with(step, When::After, code);
        };
        let ends = |step| [&[step, Step::LookKeys][..], &SYNCED].concat();
        lie(Step::CommitKeys);
        assert_eq!(case.commit(None, to), KeyCommit::Written);
        assert!(case.seen().ends_with(&ends(Step::CommitKeys)));
        assert_eq!((case.current(), case.next()), (Some(to), None));
        let name = case.retired_name(to).unwrap();
        lie(Step::RetireKeys);
        assert_eq!(case.retire(to, &name), KeyRetirement::Done);
        assert!(case.seen().ends_with(&ends(Step::RetireKeys)));
        assert_eq!(case.names(), BTreeSet::from([name.as_str().to_owned()]));
    }
}

/// `Unknown` after a rename that a failed sync follows: `confirm` says which file stands, and only
/// a sync that works lets it. Then a power cut takes the rename back, and the commit does it again.
/// Break: `confirm` with no sync, or `Unknown` as `NotWritten`.
#[test]
fn an_unknown_commit_is_confirmed_both_ways() {
    let (case, first) = Case::with(1);
    let old = std::fs::read(case.at(KEYS)).unwrap();
    let to = case.prepare(Some(first), 2).unwrap();
    case.fail(Step::SyncZone, When::Before);
    assert!(matches!(
        case.commit(Some(first), to),
        KeyCommit::Unknown(_)
    ));
    assert!(case.confirm(Some(first), to).is_err());
    case.clear();
    assert_eq!(case.confirm(Some(first), to), Ok(KeyStand::To));

    std::fs::rename(case.at(KEYS), case.at(NEXT)).unwrap();
    case.place(KEYS, &old);
    case.fail(Step::SyncZone, When::Before);
    assert!(case.confirm(Some(first), to).is_err());
    case.clear();
    assert_eq!(case.confirm(Some(first), to), Ok(KeyStand::From));
    assert_eq!(case.commit(Some(first), to), KeyCommit::Written);
    // The second run of a commit that did its rename.
    case.fail(Step::SyncZone, When::Before);
    assert!(matches!(
        case.commit(Some(first), to),
        KeyCommit::Unknown(_)
    ));
    case.clear();
    assert_eq!(case.commit(Some(first), to), KeyCommit::Written);

    // A look after a rename that gives an error, where the look fails too: the next step.
    let third = case.prepare(Some(to), 3).unwrap();
    case.clear();
    case.fail(Step::CommitKeys, When::After);
    let look = case.walk().len() + 2 * FILE.len() + 1;
    case.files.files.faults.fail_at(look, When::Before);
    assert!(matches!(
        case.commit(Some(to), third),
        KeyCommit::Unknown(_)
    ));
}

/// A third file, and none where there was one, is neither side of the change. Break: `From` for
/// each file that is not the new one.
#[test]
fn a_third_file_is_no_side_of_the_change() {
    let (case, first) = Case::with(1);
    let to = case.prepare(Some(first), 2).unwrap();
    let mut other = Vec::new();
    {
        let (beside, _) = Case::with(1);
        other.extend(std::fs::read(beside.at(KEYS)).unwrap());
    }
    case.place(KEYS, &other);
    let refused = KeyCommit::NotWritten(KeyFileFault::Other);
    assert_eq!(case.confirm(Some(first), to), Ok(KeyStand::Other));
    assert_eq!(case.commit(Some(first), to), refused);
    std::fs::remove_file(case.at(KEYS)).unwrap();
    assert_eq!(case.confirm(Some(first), to), Ok(KeyStand::Other));
    assert_eq!(case.commit(Some(first), to), refused);
    // A first key where the directory of the zone is gone.
    std::fs::remove_dir_all(case.at("")).unwrap();
    assert_eq!(case.confirm(None, to), Ok(KeyStand::From));
    assert_eq!(case.commit(None, to), refused);
}

/// Two files of one revision with other keys are two files. Break: compare the revision.
#[test]
fn a_revision_proves_nothing() {
    let (case, first) = Case::with(7);
    let twin = keys(7).identity();
    assert_eq!(case.prepare(Some(twin), 8), Err(KeyFileFault::Other));
    assert_eq!(case.prepare(None, 8), Err(KeyFileFault::Other));
    let to = case.prepare(Some(first), 8).unwrap();
    let refused = KeyCommit::NotWritten(KeyFileFault::Other);
    assert_eq!(case.commit(Some(twin), to), refused);
    assert_eq!(case.commit(None, to), refused);
    assert_eq!(case.commit(Some(first), twin), refused);
    assert_eq!(case.current(), Some(first));
    let name = retired(7, 1);
    let other = KeyRetirement::NotRetired(KeyFileFault::Other);
    assert_eq!(case.retire(twin, &name), other);
    assert_eq!(case.retired_name(twin), Err(KeyFileFault::Other));
}

/// The next file of an open decision stays, and one that changed after `prepare` is not renamed.
/// Break: `prepare` removes what is there, or `commit` does not read the next file.
#[test]
fn a_next_file_of_another_change_stays() {
    let (case, first) = Case::with(1);
    let to = case.prepare(Some(first), 2).unwrap();
    assert_eq!(case.prepare(Some(first), 2), Err(KeyFileFault::NextThere));
    assert_eq!(case.next(), Some(to));
    let mut text = std::fs::read(case.at(NEXT)).unwrap();
    text.pop();
    case.place(NEXT, &text);
    let refused = KeyCommit::NotWritten(KeyFileFault::Other);
    assert_eq!(case.commit(Some(first), to), refused);
    assert_eq!(case.current(), Some(first));
}

/// The next file gives its keys by its own apex, and one that is cut, of a wrong mode or behind a
/// link gives none. A file that is not there is no error. Breaks: read `keys.toml`; read on from the
/// end of the apex; take the apex of the caller.
#[test]
fn the_next_file_is_read_by_its_own_apex() {
    let (case, first) = Case::with(1);
    assert!(case.files.read_next(&case.zone).unwrap().is_none());
    let to = case.prepare(Some(first), 2).unwrap();
    let next = case.files.read_next(&case.zone).unwrap().unwrap();
    assert_eq!((next.identity(), next.apex()), (to, &apex()));
    case.fail(Step::Read, When::Before);
    let failed = case.files.read_next(&case.zone).map(drop);
    assert!(matches!(failed, Err(KeyFileFault::Step { .. })));
    case.clear();
    set_mode(&case.at(NEXT), 0o644);
    let refused = case.files.read_next(&case.zone).map(drop);
    let wrong_mode = KeyFileFault::Refused(SecretFault::WrongMode);
    assert_eq!(refused, Err(wrong_mode));
    set_mode(&case.at(NEXT), 0o600);
    let mut text = std::fs::read(case.at(NEXT)).unwrap();
    text.pop();
    case.place(NEXT, &text);
    let cut = case.files.read_next(&case.zone).map(drop);
    assert_eq!(cut, Err(KeyFileError::NotTheForm.into()));
}

/// An empty next file holds no key, so it is damaged whatever its mode is: a stop right after its
/// create leaves it with the mode of the umask. One octet can be of a key, and so can an empty
/// `keys.toml` be of a disk that lost its data: a wrong mode refuses both. Breaks: judge the mode
/// first; take a file with content for empty; the same for `keys.toml`.
#[test]
fn an_empty_next_file_is_damaged_whatever_its_mode() {
    let (case, _) = Case::with(1);
    let wrong_mode = KeyFileFault::Refused(SecretFault::WrongMode);
    for mode in [0o600, 0o400, 0o200, 0o000, 0o644] {
        case.place(NEXT, b"");
        set_mode(&case.at(NEXT), mode);
        let read = case.files.read_next(&case.zone).map(drop);
        assert_eq!(read, Err(KeyFileError::NotTheForm.into()), "{mode:o}");
        assert_eq!(case.files.discard(&case.zone), Ok(true), "{mode:o}");
    }
    case.place(NEXT, b"v");
    set_mode(&case.at(NEXT), 0o400);
    let read = case.files.read_next(&case.zone).map(drop);
    assert_eq!(read, Err(wrong_mode));
    case.place(KEYS, b"");
    set_mode(&case.at(KEYS), 0o400);
    let read = case.files.read(&case.zone, &apex()).map(drop);
    assert_eq!(read, Err(wrong_mode));
}

/// A stop in the middle of the write of a next file leaves a part of it. Each part is damaged for good,
/// so its change can delete it, and then the next file is written. Break: a part reads as a file of a
/// later build.
#[test]
fn each_part_of_a_next_file_is_damaged() {
    let (case, from) = Case::with(1);
    case.prepare(Some(from), 2).unwrap();
    let whole = std::fs::read(case.at(NEXT)).unwrap();
    for length in 0..whole.len() {
        case.place(NEXT, &whole[..length]);
        let fault = case.files.read_next(&case.zone).map(drop).unwrap_err();
        assert_eq!(
            fault.verdict(),
            KeyFileVerdict::Damaged,
            "{length}: {fault}"
        );
    }
    assert_eq!(case.files.discard(&case.zone), Ok(true));
    assert_eq!(case.current(), Some(from));
    assert!(case.prepare(Some(from), 2).is_ok());
}

/// A first key never goes over a file that came between the look and the rename, and neither does a
/// retired file. Break: a rename that replaces.
#[test]
fn a_rename_to_a_free_name_replaces_nothing() {
    let case = Case::new();
    let to = case.prepare(None, 1).unwrap();
    let place = |name: &str| {
        let path = case.at(name);
        move || std::fs::write(path, "x").unwrap()
    };
    // After the look at the name, right before the rename.
    let late = place(KEYS);
    case.files.files.faults.before_step(Step::CommitKeys, late);
    let refused = KeyCommit::NotWritten(KeyFileFault::Other);
    assert_eq!(case.commit(None, to), refused);
    assert_eq!(std::fs::read(case.at(KEYS)).unwrap(), b"x");
    assert_eq!(case.next(), Some(to));
    std::fs::remove_file(case.at(KEYS)).unwrap();
    assert_eq!(case.commit(None, to), KeyCommit::Written);

    let name = case.retired_name(to).unwrap();
    let late = place(name.as_str());
    case.files.files.faults.before_step(Step::RetireKeys, late);
    let taken = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
    assert_eq!(case.retire(to, &name), taken);
    assert_eq!(std::fs::read(case.at(name.as_str())).unwrap(), b"x");
    assert_eq!(case.current(), Some(to));
}

/// Signing off and on twice keeps both retired files with their keys, and an archive with an old
/// revision beside a retired file of that revision keeps both too. Break: start the revision again
/// at 1, or name a file by its revision alone.
#[test]
fn each_retired_file_stays() {
    let case = Case::new();
    let mut all = Vec::new();
    for revision in 1..=2 {
        assert_eq!(
            case.files.next_revision(&case.zone, &apex(), None),
            Ok(revision)
        );
        let identity = case.put(None, revision);
        assert_eq!(
            case.files.next_revision(&case.zone, &apex(), None),
            Ok(revision + 1)
        );
        let name = case.retired_name(identity).unwrap();
        assert_eq!(name, retired(revision, 1));
        assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
        all.push((name, identity));
    }
    let restored = case.put(None, 2);
    let name = case.retired_name(restored).unwrap();
    assert_eq!(name, retired(2, 2));
    assert_eq!(case.retire(restored, &name), KeyRetirement::Done);
    all.push((name, restored));
    assert_eq!(case.names().len(), 3);
    for (name, identity) in all {
        let mut file = File::open(case.at(name.as_str())).unwrap();
        assert_eq!(KeyFileId::read_from(&mut file), Ok(identity));
    }
}

/// Each state of the two names, twice. A file that is missing under both is missing, and not
/// retired. Break: `Missing` as `Done`, or a taken name with no file at `keys.toml` as `Missing`.
#[test]
fn a_retirement_goes_by_the_two_names() {
    let taken = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
    let other = KeyRetirement::NotRetired(KeyFileFault::Other);
    let name = retired(1, 1);
    let twice = |case: &Case, identity, expected| {
        for _ in 0..2 {
            assert_eq!(case.retire(identity, &name), expected);
        }
    };
    let (case, identity) = Case::with(1);
    twice(&case, identity, KeyRetirement::Done);
    // Another file at `keys.toml` after it, such as one that a restore placed.
    case.put(None, 2);
    twice(&case, identity, other);
    std::fs::remove_file(case.at(KEYS)).unwrap();
    twice(&case, identity, KeyRetirement::Done);
    // Only the retired name, with another file.
    twice(&case, keys(1).identity(), taken);
    std::fs::remove_file(case.at(name.as_str())).unwrap();
    twice(&case, identity, KeyRetirement::Missing);
    std::fs::remove_dir_all(case.dir.path().join("secrets")).unwrap();
    twice(&case, identity, KeyRetirement::Missing);

    let (case, identity) = Case::with(1);
    std::fs::copy(case.at(KEYS), case.at(name.as_str())).unwrap();
    twice(&case, identity, taken);
}

/// A retirement that fails at any step never says `Missing` or a false `Done`, and the same call
/// after a restart ends it, also where a power cut took the rename back. So does the second run of
/// one that did its rename. A file that a person removed is `Missing` only after a sync. Break: a
/// look that fails as an absent file, `Missing` with no sync, or `Done` with no sync of the file.
#[test]
fn a_retirement_that_fails_tells_the_truth() {
    let name = retired(1, 1);
    for renamed in [false, true] {
        let start = || {
            let (case, identity) = Case::with(1);
            if renamed {
                std::fs::rename(case.at(KEYS), case.at(name.as_str())).unwrap();
            }
            (case, identity)
        };
        let done = |case: &Case, identity| {
            assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
            assert_eq!(case.names(), BTreeSet::from([name.as_str().to_owned()]));
        };
        let (case, identity) = start();
        for cut in case.cuts(|case| done(case, identity)) {
            let (mut case, identity) = start();
            case.cut(cut);
            let retired = case.retire(identity, &name);
            let expected = match (cut.step, cut.when) {
                (Step::RetireKeys, When::Before) => matches!(
                    retired,
                    KeyRetirement::NotRetired(KeyFileFault::Step { .. })
                ),
                (Step::RetireKeys, When::After) => retired == KeyRetirement::Done,
                _ => matches!(retired, KeyRetirement::Unknown(_)),
            };
            assert!(expected, "{cut:?}: {retired:?}");
            case.restart();
            done(&case, identity);
            std::fs::rename(case.at(name.as_str()), case.at(KEYS)).unwrap();
            done(&case, identity);
        }
    }
    let (case, identity) = Case::with(1);
    std::fs::remove_file(case.at(KEYS)).unwrap();
    case.fail(Step::SyncZone, When::Before);
    let retired = case.retire(identity, &name);
    assert!(matches!(retired, KeyRetirement::Unknown(_)), "{retired:?}");
}

/// What has the retired name and is not the retired file is a taken name, whatever it is, and what
/// is at `keys.toml` is judged first. Break: open the retired name before the look at it, or before
/// `keys.toml`.
#[test]
fn an_occupied_retired_name_is_taken() {
    let name = retired(1, 1);
    let taken = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
    let other = KeyRetirement::NotRetired(KeyFileFault::Other);
    type Make = fn(&Path);
    let makes: [Make; 4] = [
        |at| symlink("elsewhere", at).unwrap(),
        |at| std::fs::create_dir(at).unwrap(),
        |at| {
            std::fs::write(at, vec![b'x'; KeyFile::MAX_OCTETS + 1]).unwrap();
            set_mode(at, 0o600);
        },
        |at| {
            std::fs::write(at, "x").unwrap();
            set_mode(at, 0o600);
        },
    ];
    for make in makes {
        let (case, identity) = Case::with(1);
        make(&case.at(name.as_str()));
        assert_eq!(case.retire(identity, &name), taken);
        assert_eq!(case.retire(keys(1).identity(), &name), other);
        assert_eq!(case.current(), Some(identity));
        std::fs::remove_file(case.at(KEYS)).unwrap();
        assert_eq!(case.retire(identity, &name), taken);
        assert!(case.at(name.as_str()).symlink_metadata().is_ok());
    }
}

/// A retired file with a wrong mode or a second name can be the only copy of its keys, so its fault
/// is told and not a taken name. Break: call each file that is refused a taken name.
#[test]
fn a_retired_file_that_is_refused_gives_its_fault() {
    let (case, identity) = Case::with(1);
    let name = retired(1, 1);
    let done = || assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
    let refused = |fault| {
        let refused = KeyRetirement::NotRetired(fault);
        assert_eq!(case.retire(identity, &name), refused);
    };
    done();
    let at = case.at(name.as_str());
    set_mode(&at, 0o640);
    refused(KeyFileFault::Refused(SecretFault::WrongMode));
    set_mode(&at, 0o600);
    done();
    let second = case.dir.path().join("second");
    std::fs::hard_link(&at, &second).unwrap();
    refused(KeyFileFault::Linked);
    std::fs::remove_file(second).unwrap();
    done();
}

/// `Ok` of a discard is an absence that is synced, also where nothing was there. Break: leave out
/// the sync where no file was there.
#[test]
fn a_discard_ends_with_a_synced_absence() {
    let (case, first) = Case::with(1);
    case.prepare(Some(first), 2).unwrap();
    case.fail(Step::DiscardKeys, When::Before);
    assert!(case.files.discard(&case.zone).is_err());
    assert!(case.next().is_some());
    case.clear();
    case.fail(Step::SyncZone, When::Before);
    assert!(case.files.discard(&case.zone).is_err());
    assert_eq!(case.next(), None);
    assert!(case.files.discard(&case.zone).is_err());
    case.clear();
    assert_eq!(case.files.discard(&case.zone), Ok(false));
    assert_eq!(case.current(), Some(first));
}

/// A file whose key does not load, one that is damaged after its head and one with no revision are
/// proved and retired. A file of a later build keeps its place. Break: read the keys for the name.
#[test]
fn a_file_that_does_not_load_is_retired() {
    let (case, _) = Case::with(3);
    let good = std::fs::read_to_string(case.at(KEYS)).unwrap();
    let start = good.find("private = \"").unwrap() + "private = \"".len();
    let no_key = format!(
        "{}{}\"\n",
        &good[..start],
        "A".repeat(good.len() - start - 2)
    );
    let cut = good[..start].to_owned();
    let named = retired(3, 1);
    let damaged = RetiredName::of(None, 1).unwrap();
    for (text, verdict, name) in [
        (no_key, KeyFileVerdict::Keep, named.clone()),
        (cut, KeyFileVerdict::Damaged, named),
        (String::from("x"), KeyFileVerdict::Damaged, damaged.clone()),
        (
            good.replace("revision = 3", "revision = 0"),
            KeyFileVerdict::Damaged,
            damaged.clone(),
        ),
        (
            good.replace("revision = 3", &format!("revision = {}", u64::MAX)),
            KeyFileVerdict::Damaged,
            damaged,
        ),
    ] {
        case.place(KEYS, text.as_bytes());
        let fault = case.files.read(&case.zone, &apex()).err().unwrap();
        assert_eq!(fault.verdict(), verdict, "{fault}");
        assert!(!format!("{fault} {fault:?}").contains("AAAA"));
        let identity = case.current().unwrap();
        assert_eq!(case.retired_name(identity), Ok(name.clone()));
        assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
        std::fs::remove_file(case.at(name.as_str())).unwrap();
    }
    case.place(
        KEYS,
        good.replacen("version = 1", "version = 2", 1).as_bytes(),
    );
    let later = Err(KeyFileFault::Content(KeyFileError::Version));
    assert_eq!(case.retired_name(case.current().unwrap()), later);
    assert_eq!(
        case.files.next_revision(&case.zone, &apex(), None).err(),
        later.err()
    );
}

/// A damaged file that gives no revision stops the next one only where the change does not retire
/// that very file. The revision of a damaged file that still gives one counts, and so do the retired
/// files. Break: `leaves` that forgives each fault or each file, or a damaged file as revision 0.
#[test]
fn a_damaged_file_that_leaves_stops_no_revision() {
    let (case, _) = Case::with(3);
    case.place(retired(5, 1).as_str(), b"x");
    let good = std::fs::read_to_string(case.at(KEYS)).unwrap();
    let next = |leaves| case.files.next_revision(&case.zone, &apex(), leaves);
    let other = keys(1).identity();
    for text in [
        String::new(),
        "\0".repeat(good.len()),
        good.replacen("version", "varsion", 1),
        good.replace("revision = 3", "revision = 0"),
    ] {
        case.place(KEYS, text.as_bytes());
        let identity = case.current().unwrap();
        let fault = next(None).unwrap_err();
        assert!(matches!(fault, KeyFileFault::Content(_)), "{fault}");
        assert_eq!(fault.verdict(), KeyFileVerdict::Damaged, "{fault}");
        assert_eq!(next(Some(other)), Err(fault), "{fault}");
        assert_eq!(next(Some(identity)), Ok(6), "{fault}");
    }
    // Damaged after the head, with a revision above that of each retired file.
    let cut = good.replace("revision = 3", "revision = 8");
    case.place(KEYS, &cut.as_bytes()[..cut.find("private").unwrap()]);
    assert_eq!(next(case.current()), Ok(9));

    for (text, fault) in [
        (
            good.replacen("version = 1", "version = 2", 1),
            KeyFileError::Version,
        ),
        (
            good.replace("example.org.", "example.net."),
            KeyFileError::OtherApex,
        ),
    ] {
        case.place(KEYS, text.as_bytes());
        assert_eq!(next(case.current()), Err(fault.into()));
    }
    case.place(KEYS, b"");
    let identity = case.current();
    set_mode(&case.at(KEYS), 0o644);
    let refused = Err(KeyFileFault::Refused(SecretFault::WrongMode));
    assert_eq!(next(identity), refused);
}

/// The retired files are found by their names, and nothing else is one. Break: open the directory
/// of a zone that has none, or take each name.
#[test]
fn the_retired_files_are_listed() {
    let case = Case::new();
    assert_eq!(case.files.retired(&case.zone), Ok(RetiredFiles::default()));
    let first = case.put(None, 1);
    assert_eq!(case.files.retired(&case.zone), Ok(RetiredFiles::default()));
    let name = case.retired_name(first).unwrap();
    assert_eq!(case.retire(first, &name), KeyRetirement::Done);
    case.put(None, 2);
    for other in ["keys.retired-02.toml", "keys.toml.next", "x"] {
        case.place(other, b"x");
    }
    let damaged = RetiredName::of(None, 1).unwrap();
    case.place(damaged.as_str(), b"");
    let found = case.files.retired(&case.zone).unwrap();
    assert_eq!(found.names, [name, damaged]);
    assert_eq!(found.total, 2);
}

/// The last revision has none after it, whether a key file or a retired one has it. A name with a
/// later one is no name of this module. Break: add one with no bound.
#[test]
fn the_last_revision_has_an_end() {
    let last = KeyFile::MAX_REVISION;
    let next = |case: &Case| case.files.next_revision(&case.zone, &apex(), None);
    let (case, _) = Case::with(last - 1);
    assert_eq!(next(&case), Ok(last));
    case.place(&format!("keys.retired-{}.toml", u64::MAX), b"x");
    assert_eq!(next(&case), Ok(last));
    case.place(retired(last, 1).as_str(), b"x");
    assert_eq!(next(&case), Err(KeyFileFault::LastRevision));
    let (case, _) = Case::with(last);
    assert_eq!(next(&case), Err(KeyFileFault::LastRevision));
}

/// A file of this form that is too long is damaged, so a restore can move it. It has no identity,
/// so no call names or retires it. Break: judge the length by the metadata.
#[test]
fn a_file_that_is_too_long_is_damaged() {
    let (case, identity) = Case::with(1);
    let mut text = std::fs::read(case.at(KEYS)).unwrap();
    text.resize(KeyFile::MAX_OCTETS + 1, b'\n');
    case.place(KEYS, &text);
    let fault = case.files.read(&case.zone, &apex()).err().unwrap();
    assert_eq!(fault, KeyFileFault::Content(KeyFileError::TooLarge));
    assert_eq!(fault.verdict(), KeyFileVerdict::Damaged);
    assert_eq!(case.files.current(&case.zone), Err(fault));
    assert_eq!(case.retired_name(identity), Err(fault));
    let refused = KeyRetirement::NotRetired(fault);
    assert_eq!(case.retire(identity, &retired(1, 1)), refused);
}

/// A look gives the identity also where the content gives no key, from one open. A file that is refused
/// or too long gives its fault alone, and no fault has an octet of the file.
/// Breaks: a fault of the content hides the identity. The content comes from a second open.
#[test]
fn a_look_names_the_file_that_gives_no_key() {
    let look = |case: &Case| KeyFiles::look(&case.files, &case.zone, &apex());
    let case = Case::new();
    assert!(matches!(look(&case), Ok(None)));
    let (case, identity) = Case::with(3);
    case.clear();
    let found = look(&case).unwrap().unwrap();
    // One open, and the file is read again from its start for the keys and for the apex.
    let once = [&FILE[..], &[Step::Read, Step::Read]].concat();
    assert_eq!(case.seen(), [case.walk(), once].concat());
    assert_eq!((found.identity, found.apex), (identity, Some(apex())));
    assert_eq!(found.keys.unwrap().identity(), identity);

    let good = std::fs::read_to_string(case.at(KEYS)).unwrap();
    let other: Name<'static> = Name::from_text("other.test").unwrap();
    let of_other = keys_of(&other, 1);
    for (text, error, apex) in [
        (String::from("SECRET"), KeyFileError::NotTheForm, None),
        (
            good.replacen("version = 1", "version = 2", 1),
            KeyFileError::Version,
            None,
        ),
        (
            format!("{good}SECRET"),
            KeyFileError::NotTheForm,
            Some(apex()),
        ),
    ] {
        case.place(KEYS, text.as_bytes());
        let found = look(&case).unwrap().unwrap();
        assert_eq!(Some(found.identity), case.current());
        let given = found.keys.err().unwrap();
        assert!(!format!("{given} {given:?}").contains("SECRET"), "{given}");
        assert_eq!((given, found.apex), (error, apex));
    }
    std::fs::remove_file(case.at(KEYS)).unwrap();
    let made = tempfile::NamedTempFile::new().unwrap();
    of_other.write_to(made.as_file()).unwrap();
    case.place(KEYS, &std::fs::read(made.path()).unwrap());
    let found = look(&case).unwrap().unwrap();
    assert_eq!(found.keys.err(), Some(KeyFileError::OtherApex));
    assert_eq!(
        (found.identity, found.apex),
        (of_other.identity(), Some(other))
    );

    set_mode(&case.at(KEYS), 0o640);
    let refused = KeyFileFault::Refused(SecretFault::WrongMode);
    assert_eq!(look(&case).err(), Some(refused));
    case.place(KEYS, &vec![b'x'; KeyFile::MAX_OCTETS + 1]);
    assert_eq!(look(&case).err(), case.files.current(&case.zone).err());
}

/// A link, a FIFO, a socket, a directory, a hard link and a wrong mode are refused at each level,
/// and nothing changes. What is no file is refused before it is opened, because the open of a device
/// can wait. Break: follow a link, open before the look, or leave out a check.
#[test]
fn what_is_not_a_kept_file_is_refused() {
    use KeyFileFault::Refused;
    use SecretFault::*;
    let refused = |case: Case, at: &str, refused: KeyFileFault| {
        let at_the_file = at.ends_with(KEYS);
        let case = in_time(move || {
            let id = keys(1).identity();
            assert_eq!(case.files.current(&case.zone), Err(refused));
            assert_eq!(case.files.read(&case.zone, &apex()).err(), Some(refused));
            assert_eq!(case.prepare(None, 1), Err(refused));
            assert_eq!(case.commit(None, id), KeyCommit::Unknown(refused));
            assert_eq!(case.confirm(None, id), Err(refused));
            let name = retired(1, 1);
            let retired = match at_the_file {
                true => KeyRetirement::NotRetired(refused),
                false => KeyRetirement::Unknown(refused),
            };
            assert_eq!(case.retire(id, &name), retired);
            case
        });
        assert!(case.dir.path().join(at).symlink_metadata().is_ok(), "{at}");
    };
    for wrong in [0o640, 0o644, 0o700, 0o400] {
        let (case, _) = Case::with(1);
        set_mode(&case.at(KEYS), wrong);
        refused(case, "secrets/dnssec/home/keys.toml", Refused(WrongMode));
    }
    type Make = fn(&Path);
    let makes: [(Make, SecretFault); 4] = [
        (|at| symlink("elsewhere", at).unwrap(), Link),
        (|at| std::fs::create_dir(at).unwrap(), NotAFile),
        (
            |at| drop(std::os::unix::net::UnixListener::bind(at).unwrap()),
            NotAFile,
        ),
        (
            |at| {
                // rustix has no `mknodat` on macOS, so the tool makes the pipe.
                let made = std::process::Command::new("mkfifo").arg(at).status();
                assert!(made.unwrap().success());
                set_mode(at, 0o600);
            },
            NotAFile,
        ),
    ];
    for (make, fault) in makes {
        let (case, _) = Case::with(1);
        std::fs::remove_file(case.at(KEYS)).unwrap();
        make(&case.at(KEYS));
        case.clear();
        assert_eq!(case.files.current(&case.zone), Err(Refused(fault)));
        assert!(!case.seen().contains(&Step::Read), "it was opened");
        refused(case, "secrets/dnssec/home/keys.toml", Refused(fault));
    }
    let (case, _) = Case::with(1);
    std::fs::hard_link(case.at(KEYS), case.dir.path().join("second")).unwrap();
    case.clear();
    assert_eq!(case.files.current(&case.zone), Err(KeyFileFault::Linked));
    assert!(!case.seen().contains(&Step::Read), "it was opened");
    refused(case, "secrets/dnssec/home/keys.toml", KeyFileFault::Linked);
    for at in ["secrets", "secrets/dnssec", "secrets/dnssec/home"] {
        let (case, _) = Case::with(1);
        set_mode(&case.dir.path().join(at), 0o750);
        refused(case, at, Refused(DirectoryWrongMode));
        let (case, _) = Case::with(1);
        let path = case.dir.path().join(at);
        std::fs::rename(&path, case.dir.path().join("moved")).unwrap();
        symlink(case.dir.path().join("moved"), &path).unwrap();
        refused(case, at, Refused(DirectoryLink));
    }
}

/// The lock of the state root is held for as long as something can write. Break: keep only the
/// descriptor of the root.
#[test]
fn the_files_hold_the_lock() {
    let Case {
        owner, files, dir, ..
    } = Case::new();
    drop(owner);
    assert!(Owner::take(dir.path()).is_err());
    drop(files);
    state::owner::testing::take(dir.path()).unwrap();
}

/// A directory in another case is refused, as the list leaves it out. Where the file system tells
/// case apart, the test hands in the directory that one with no regard to case finds for `home`,
/// and a second directory in another case beside `home` changes nothing. Break: take the directory
/// as it is.
#[test]
fn a_directory_in_another_case_is_refused() {
    let (case, first) = Case::with(1);
    let dnssec = case.dir.path().join("secrets/dnssec");
    let open = |path: &Path| File::open(path).unwrap();
    let folds = std::fs::create_dir(dnssec.join("HOME")).is_err();
    assert_eq!(case.current(), Some(first));
    if !folds {
        std::fs::remove_dir(dnssec.join("HOME")).unwrap();
    }
    std::fs::rename(dnssec.join("home"), dnssec.join("HOME")).unwrap();
    let found = open(&dnssec.join("HOME"));
    let spelled = |name| case.files.spelled(&open(&dnssec), name, &found);
    assert_eq!(spelled("home"), Err(KeyFileFault::Spelling));
    assert_eq!(spelled("HOME"), Ok(()));
    if folds {
        assert_eq!(case.files.current(&case.zone), Err(KeyFileFault::Spelling));
    }
    assert_eq!(case.files.zones(), Ok(Vec::new()));
}

/// The files are those of the directory whose lock the process holds. Break: open the path at each
/// call, or leave out the compare.
#[test]
fn the_files_are_those_of_the_locked_root() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("state");
    std::fs::create_dir(&root).unwrap();
    set_mode(&root, 0o700);
    let owner = Arc::new(state::owner::testing::take(&root).unwrap());
    let files = DnssecFiles::of(owner.clone()).unwrap();
    std::fs::rename(&root, base.path().join("moved")).unwrap();
    std::fs::create_dir(&root).unwrap();
    let zone = ZoneId::new("home").unwrap();
    files.prepare(&zone, &apex(), None, &keys(1)).unwrap();
    assert!(
        base.path()
            .join("moved/secrets/dnssec/home/keys.toml.next")
            .exists()
    );
    assert!(!root.join("secrets").exists());
    let step = DnssecFiles::of(owner).err().map(|failed| failed.step);
    assert_eq!(step, Some(Step::RootMoved));
}

/// The start asks each zone for its next file. Another name is left out, and a zone with a wrong
/// file beside it hides no other. Break: take each name.
#[test]
fn the_zones_are_listed_in_order() {
    let (mut case, _) = Case::with(1);
    case.zone = ZoneId::new("a-first").unwrap();
    let next = case.prepare(None, 1).unwrap();
    std::fs::create_dir(case.dir.path().join("secrets/dnssec/Not_A_Zone")).unwrap();
    let zones = case.files.zones().unwrap();
    assert_eq!(
        zones.iter().map(ZoneId::as_str).collect::<Vec<_>>(),
        ["a-first", "home"]
    );
    let nexts: Vec<_> = zones
        .iter()
        .map(|zone| case.files.next(zone).unwrap())
        .collect();
    assert_eq!(nexts, [Some(next), None]);
    set_mode(&case.dir.path().join("secrets/dnssec/home"), 0o750);
    assert_eq!(case.files.zones(), Ok(zones));
    case.fail(Step::ListKeys, When::Before);
    assert!(case.files.zones().is_err());
}

/// The head gives the apex with no zone asked for, also where a key does not load. A name with no
/// `keys.toml` gives none, and a fault is told. Break: read the keys, or take a fault for no file.
#[test]
fn the_apex_comes_from_the_head() {
    let (mut case, _) = Case::with(1);
    assert_eq!(case.files.apex(&case.zone), Ok(Some(apex())));
    let text = std::fs::read_to_string(case.at(KEYS)).unwrap();
    let head = text.split_once("algorithm").unwrap().0;
    case.place(KEYS, head.as_bytes());
    assert_eq!(case.files.apex(&case.zone), Ok(Some(apex())));
    case.place(KEYS, b"");
    let form = KeyFileFault::Content(KeyFileError::NotTheForm);
    assert_eq!(case.files.apex(&case.zone), Err(form));
    set_mode(&case.at(KEYS), 0o640);
    let refused = KeyFileFault::Refused(SecretFault::WrongMode);
    assert_eq!(case.files.apex(&case.zone), Err(refused));
    case.zone = ZoneId::new("a-first").unwrap();
    assert_eq!(case.files.apex(&case.zone), Ok(None));
    case.prepare(None, 1).unwrap();
    assert_eq!(case.files.apex(&case.zone), Ok(None));
}

/// What can be no key file stops nothing: a regular file at the name of a directory, and a `secrets/`
/// of a wrong mode with nothing below it named `dnssec`. A link, a FIFO, and a wrong mode with that
/// name in it are faults, and so is a look that fails.
/// Breaks: a fault for each, also only for the prepared file. No key file for each wrong mode, or for
/// a link.
#[test]
fn what_can_be_no_key_file_stops_nothing() {
    use SecretFault::{DirectoryLink, DirectoryNotADirectory, DirectoryWrongMode};
    let refused = KeyFileFault::Refused;
    for at in ["secrets", "secrets/dnssec", "secrets/dnssec/home"] {
        // A FIFO is no directory too, and nothing proves that no key file was there.
        for (kind, fault) in [
            ("file", None),
            ("link", Some(DirectoryLink)),
            ("fifo", Some(DirectoryNotADirectory)),
        ] {
            let (case, _) = Case::with(1);
            let path = case.dir.path().join(at);
            std::fs::rename(&path, case.dir.path().join("moved")).unwrap();
            match kind {
                "file" => std::fs::write(&path, b"").unwrap(),
                "link" => symlink("moved", &path).unwrap(),
                _ => assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&path)
                        .status()
                        .unwrap()
                        .success()
                ),
            }
            let (zones, apex, next) = in_time(move || {
                let next = case.files.read_next(&case.zone);
                let next = next.map(|next| next.is_some());
                (case.files.zones(), case.files.apex(&case.zone), next)
            });
            assert_eq!(
                apex,
                fault.map_or(Ok(None), |fault| Err(refused(fault))),
                "{at}: {kind}"
            );
            assert_eq!(
                next,
                fault.map_or(Ok(false), |fault| Err(refused(fault))),
                "{at}: {kind}"
            );
            if at.ends_with("home") {
                assert_eq!(zones.map(|zones| zones.len()), Ok(1), "{kind}");
            } else {
                assert_eq!(
                    zones,
                    fault.map_or(Ok(Vec::new()), |fault| Err(refused(fault))),
                    "{at}: {kind}"
                );
            }
        }
    }
    let wrong = Err(refused(DirectoryWrongMode));
    let case = Case::new();
    let secrets = case.dir.path().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    set_mode(&secrets, 0o755);
    assert_eq!(case.files.zones(), Ok(Vec::new()));
    case.fail(Step::LookKeys, When::Before);
    assert!(
        case.files
            .zones()
            .is_err_and(|fault| fault != refused(DirectoryWrongMode))
    );
    case.clear();
    symlink("nowhere", secrets.join("dnssec")).unwrap();
    assert_eq!(case.files.zones(), wrong);
    let (case, _) = Case::with(1);
    set_mode(&case.dir.path().join("secrets/dnssec"), 0o755);
    assert_eq!(case.files.zones(), wrong);
    set_mode(&case.dir.path().join("secrets/dnssec"), 0o700);
    set_mode(&case.dir.path().join("secrets"), 0o755);
    assert_eq!(case.files.zones(), wrong);
}

/// Whether the mark of the loss stands after a start on the root of `case`, whose facts of the signing
/// are lost, with its key files. `after` runs when the start is over.
#[cfg(debug_assertions)]
fn keeps_the_mark(case: Case, after: impl FnOnce()) -> bool {
    let decided = |path: PathBuf| config::Decided {
        path,
        source: config::Source::Flag,
    };
    let other = tempfile::tempdir().unwrap();
    let roots = config::Roots {
        config: decided(other.path().join("config")),
        state: decided(case.dir.path().to_path_buf()),
        runtime: decided(other.path().join("run")),
    };
    std::fs::create_dir(&roots.config.path).unwrap();
    let now = tadoru_core::UnixSeconds::new(100);
    // The mark of a server that had a witness.
    let ledger = state::testing::control(case.dir.path()).unwrap();
    ledger.mark_witness_since(now).unwrap();
    drop(ledger);
    state::testing::witness_dropped(case.dir.path()).unwrap();

    let dir = case.dir;
    let files = std::sync::Mutex::new(Some(case.files));
    let manager = config::ConfigManager::open(&roots).unwrap();
    let manager = config::with_key_files(manager, move || {
        Ok(Box::new(files.lock().unwrap().take().unwrap()))
    });
    manager.witness().open_witness(now).unwrap();
    drop(manager);
    after();
    let store = state::testing::witness(dir.path()).unwrap();
    store.read_all().unwrap().signing.lost.is_some()
}

/// A zone can have the id `secrets` or `dnssec`. The exception for the mode of the top `secrets/` is
/// not one for its directory, so a key file in it stays a fault. Break: the exception goes by the
/// name alone.
#[cfg(debug_assertions)]
#[test]
fn a_zone_named_as_a_directory_gets_no_exception() {
    for id in ["secrets", "dnssec"] {
        let (mut case, _) = Case::with(1);
        case.zone = ZoneId::new(id).unwrap();
        let _ = case.put(None, 1);
        assert_eq!(case.files.apex(&case.zone), Ok(Some(apex())), "{id}");
        let directory = case.dir.path().join("secrets/dnssec").join(id);
        set_mode(&directory, 0o755);
        let wrong = KeyFileFault::Refused(SecretFault::DirectoryWrongMode);
        assert_eq!(case.files.apex(&case.zone), Err(wrong), "{id}");
        assert!(keeps_the_mark(case, || {}), "{id}");
    }
}

/// Another entry that takes the name of `secrets/` in the middle of a walk hides no key file: the
/// start after a loss of the facts keeps the mark. `at_judged` is the swap between the judgment of
/// the mode and the next step, and else it comes between the look at the name and the open.
/// Breaks: look for `dnssec` below a path that is opened again. Take what the open found for what the
/// look saw.
#[cfg(debug_assertions)]
#[test]
fn a_swap_in_the_walk_keeps_the_mark_of_the_loss() {
    for (at_judged, empty) in [(true, true), (false, true), (false, false)] {
        let (case, _) = Case::with(1);
        let secrets = case.dir.path().join("secrets");
        set_mode(&secrets, 0o755);
        let (from, to) = (secrets.clone(), case.dir.path().join("moved"));
        let swap = move || {
            std::fs::rename(&from, &to).unwrap();
            match empty {
                true => {
                    std::fs::create_dir(&from).unwrap();
                    set_mode(&from, 0o755);
                }
                false => std::fs::write(&from, b"").unwrap(),
            }
        };
        let faults = Arc::clone(&case.files.files.faults);
        case.files
            .files
            .faults
            .before_step(Step::OpenDirectory, move || match at_judged {
                true => faults.before_any(&[Step::OpenDirectory, Step::LookKeys], swap),
                false => swap(),
            });
        let moved = case.dir.path().join("moved");
        let kept = keeps_the_mark(case, || assert!(moved.exists(), "nothing was swapped"));
        assert!(kept, "{at_judged} {empty}");
    }
}

/// A directory with one name more than the bound is refused, and one with as many is listed. Break:
/// leave out the bound.
#[test]
fn a_directory_has_a_bound_of_names() {
    let (case, _) = Case::with(1);
    for n in 1..MOST_NAMES {
        case.place(&format!("other-{n}"), b"");
    }
    let next = || case.files.next_revision(&case.zone, &apex(), None);
    assert_eq!(next(), Ok(2));
    case.place("one-more", b"");
    assert_eq!(next(), Err(KeyFileFault::TooManyNames));
}

/// More names than a list takes stop the list of the zones and no call on one zone, also where the
/// lookup needs the stored name. Break: read the stored name by the list with its bound.
#[test]
fn many_names_stop_no_zone() {
    let (case, first) = Case::with(1);
    let dnssec = case.dir.path().join("secrets/dnssec");
    for n in 0..MOST_NAMES {
        std::fs::write(dnssec.join(format!("other-{n}")), b"").unwrap();
    }
    assert_eq!(case.files.zones(), Err(KeyFileFault::TooManyNames));
    assert_eq!(case.current(), Some(first));
    if !case.folds() {
        // The directory that a volume with no regard to case finds for both names.
        std::fs::create_dir(dnssec.join("HOME")).unwrap();
        let open = |path: &Path| File::open(path).unwrap();
        let (above, found) = (open(&dnssec), open(&dnssec.join("HOME")));
        assert_eq!(case.files.spelled(&above, "home", &found), Ok(()));
        std::fs::remove_dir_all(dnssec.join("home")).unwrap();
        let refused = Err(KeyFileFault::Spelling);
        assert_eq!(case.files.spelled(&above, "home", &found), refused);
    }
}

/// The secret task waits for the applier in a change of `tls_pkcs12_password`, with `prune.lock`
/// held, while the holder of the applier changes keys. Nothing waits for the other with no end.
/// Break: take `prune.lock` in `try_commit`, or run the calls on the secret task.
#[test]
fn a_change_of_keys_waits_for_no_other_lock() {
    let task = Task::new();
    let owner = state::owner::testing::take(&task.state_root()).unwrap();
    let files = DnssecFiles::of(Arc::new(owner)).unwrap();
    let config = config::command::Transactions::of(&task.manager);
    std::thread::scope(|scope| {
        let under_applier = |_: &mut config::command::Facts| {
            let written = scope.spawn(|| task.write("secret"));
            // The task takes `prune.lock` right before it waits for the applier, and keeps it until
            // it has it. So a busy lock proves that it waits, or is about to.
            task.wait_until("the task holds prune.lock", || {
                use state::prune_lock::{PruneLock, Taken};
                let taken = PruneLock::try_take_if_made(&task.state_root());
                matches!(taken, Ok(Taken::Busy))
            });
            let zone = ZoneId::new("home").unwrap();
            in_time(move || {
                let to = files.prepare(&zone, &apex(), None, &keys(1)).unwrap();
                assert_eq!(files.commit(&zone, None, to), KeyCommit::Written);
                assert_eq!(files.confirm(&zone, None, to), Ok(KeyStand::To));
                let name = files.retired_name(&zone, &apex(), to).unwrap();
                assert_eq!(files.retire(&zone, to, &name), KeyRetirement::Done);
            });
            assert!(!written.is_finished(), "the task waits for the applier");
            written
        };
        let written = config.settle(None, None, None, under_applier).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !written.is_finished() {
            assert!(Instant::now() < until, "the change of the password ends");
            std::thread::sleep(Duration::from_millis(20));
        }
        written.join().unwrap().unwrap();
    });
    assert_eq!(task.password().as_deref(), Some("secret"));
}
