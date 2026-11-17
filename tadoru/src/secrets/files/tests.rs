//! The files of the secrets, on a real directory, with faults for the steps that a test process
//! cannot make fail.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::*;

/// When a fault strikes: before its step, or after the step did its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum When {
    Before,
    After,
}

/// The faults of one [`Files`]: the steps that fail, a step that waits for the test, what a test
/// runs after a step did its work, and every step that was reached.
#[derive(Default)]
pub(crate) struct Faults {
    failing: Mutex<Vec<(Step, When)>>,
    held: Mutex<Option<Hold>>,
    after: Mutex<Option<AfterStep>>,
    seen: Mutex<Vec<Step>>,
}

/// What a test runs after a step, and the step.
type AfterStep = (Step, Box<dyn FnOnce() + Send>);

/// How long a held step waits for the test at most, so a test that fails cannot hold its thread.
pub(crate) const HELD_AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// A step that tells the test it was reached, and waits until the test lets it go.
struct Hold {
    step: Step,
    reached: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// The code of an injected failure: EIO.
pub(crate) const INJECTED: i32 = 5;

impl Faults {
    /// Make `step` fail at `when`, each time it runs, until [`Faults::clear`].
    pub(crate) fn fail(&self, step: Step, when: When) {
        self.failing.lock().unwrap().push((step, when));
    }

    pub(crate) fn clear(&self) {
        self.failing.lock().unwrap().clear();
        self.seen.lock().unwrap().clear();
    }

    /// Hold the next run of `step`: the answer tells when it is reached, and a send on the sender
    /// lets it go.
    pub(crate) fn hold(
        &self,
        step: Step,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached, reaching) = tokio::sync::oneshot::channel();
        let (releasing, release) = std::sync::mpsc::channel();
        *self.held.lock().unwrap() = Some(Hold {
            step,
            reached,
            release,
        });
        (reaching, releasing)
    }

    /// Run `run` once, after the next run of `step` did its work and before the step after it.
    pub(crate) fn after_step(&self, step: Step, run: impl FnOnce() + Send + 'static) {
        *self.after.lock().unwrap() = Some((step, Box::new(run)));
    }

    /// Each step reached since the last [`Faults::clear`].
    pub(crate) fn seen(&self) -> Vec<Step> {
        self.seen.lock().unwrap().clone()
    }

    pub(super) fn before(&self, step: Step) -> Result<(), Failed> {
        self.seen.lock().unwrap().push(step);
        let held = {
            let mut held = self.held.lock().unwrap();
            match held.as_ref().is_some_and(|hold| hold.step == step) {
                true => held.take(),
                false => None,
            }
        };
        if let Some(hold) = held {
            let _ = hold.reached.send(());
            let _ = hold.release.recv_timeout(HELD_AT_MOST);
        }
        self.strike(step, When::Before)
    }

    pub(super) fn after(&self, step: Step) -> Result<(), Failed> {
        let run = {
            let mut after = self.after.lock().unwrap();
            match after.as_ref().is_some_and(|(at, _)| *at == step) {
                true => after.take().map(|(_, run)| run),
                false => None,
            }
        };
        if let Some(run) = run {
            run();
        }
        self.strike(step, When::After)
    }

    fn strike(&self, step: Step, when: When) -> Result<(), Failed> {
        match self.failing.lock().unwrap().contains(&(step, when)) {
            true => Err(Failed {
                step,
                cause: Cause::System(Some(INJECTED)),
            }),
            false => Ok(()),
        }
    }
}

const SECRET: NodeSecret = NodeSecret::TlsPkcs12Password;

fn node(root: &Path) -> PathBuf {
    root.join("secrets/node")
}

fn file(root: &Path) -> PathBuf {
    node(root).join("tls_pkcs12_password")
}

fn temporary(root: &Path) -> PathBuf {
    node(root).join(".tls_pkcs12_password.tmp")
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A state root whose directories of the secrets exist, with mode 0700.
fn made(root: &Path) {
    std::fs::create_dir_all(node(root)).unwrap();
    set_mode(&root.join("secrets"), 0o700);
    set_mode(&node(root), 0o700);
}

/// A file of the secret with `bytes`, at `file_mode`.
fn put(root: &Path, bytes: &[u8], file_mode: u32) {
    made(root);
    std::fs::write(file(root), bytes).unwrap();
    set_mode(&file(root), file_mode);
}

fn on_disk(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(file(root)).ok()
}

fn value(held: &Held) -> Option<&str> {
    match held {
        Held::Set { value, .. } => Some(value.expose()),
        _ => None,
    }
}

fn read_back(files: &Files) -> Held {
    files.open().held[SECRET.index()].clone()
}

fn fault(held: &Held) -> Option<SecretFault> {
    match held {
        Held::Unreadable(fault) => Some(*fault),
        _ => None,
    }
}

fn committed<T: std::fmt::Debug>(outcome: Outcome<T>) -> (T, Result<(), Failed>) {
    match outcome {
        Outcome::Committed { done, synced } => (done, synced),
        other => panic!("not committed: {other:?}"),
    }
}

fn uncommitted<T: std::fmt::Debug>(outcome: Outcome<T>) -> Failed {
    match outcome {
        Outcome::Uncommitted(failed) => failed,
        other => panic!("not uncommitted: {other:?}"),
    }
}

/// A write makes both directories with 0700 and the file with 0600, a start reads the value
/// back, and a clear removes it.
/// Break: skip the `fchmod` of the file, under a umask that leaves 0644 (the mode is then 0644).
#[test]
fn a_write_a_read_and_a_clear() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let (changed_at, synced) = committed(files.write(SECRET, &Secret::new("pässword")));
    assert_eq!(synced, Ok(()));
    assert!(changed_at.is_some());
    assert_eq!(on_disk(dir.path()).as_deref(), Some("pässword".as_bytes()));
    assert_eq!(mode(&file(dir.path())), 0o600);
    assert_eq!(mode(&dir.path().join("secrets")), 0o700);
    assert_eq!(mode(&node(dir.path())), 0o700);
    assert!(!temporary(dir.path()).exists());
    assert_eq!(value(&read_back(&files)), Some("pässword"));
    assert!(matches!(
        read_back(&files),
        Held::Set {
            changed_at: Some(_),
            ..
        }
    ));

    let (removed, synced) = committed(files.clear(SECRET));
    assert!(removed);
    assert_eq!(synced, Ok(()));
    assert!(!file(dir.path()).exists());
    assert!(matches!(read_back(&files), Held::Unset));
}

/// Each step before the commit that fails keeps the value of before, and leaves no temporary
/// file. The control with no fault writes the new value.
/// Break: drop the clean-up after a failure, or rename before the sync of the file.
#[test]
fn a_failure_before_the_rename_keeps_the_value_of_before() {
    let steps = [
        (Step::OpenRoot, When::Before),
        (Step::OpenDirectory, When::Before),
        (Step::RemoveLeftover, When::Before),
        (Step::Create, When::Before),
        (Step::Write, When::Before),
        (Step::SyncFile, When::Before),
        (Step::Rename, When::Before),
    ];
    for (step, when) in steps {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), b"old", 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(step, when);
        let failed = uncommitted(files.write(SECRET, &Secret::new("new")));
        assert_eq!(failed.step, step);
        assert_eq!(
            on_disk(dir.path()).as_deref(),
            Some(&b"old"[..]),
            "{step:?}"
        );
        assert!(!temporary(dir.path()).exists(), "{step:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let files = Files::new(dir.path().to_owned());
    assert_eq!(
        committed(files.write(SECRET, &Secret::new("new"))).1,
        Ok(())
    );
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"new"[..]));
}

/// A rename that gave an error after it took is a commit, proved by the inode of the staged file.
/// One whose look at the name fails is unknown, not unwritten.
/// Break: answer `Uncommitted` after every error of the rename.
#[test]
fn a_rename_that_took_is_a_commit_and_one_that_cannot_be_seen_is_unknown() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::Rename, When::After);
    let (_, synced) = committed(files.write(SECRET, &Secret::new("new")));
    assert_eq!(synced, Ok(()));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"new"[..]));

    files.faults.fail(Step::Look, When::Before);
    match files.write(SECRET, &Secret::new("newer")) {
        Outcome::Unknown(failed) => assert_eq!(failed.step, Step::Rename),
        other => panic!("not unknown: {other:?}"),
    }
    // It did take, which is why only a look could have said so.
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"newer"[..]));

    // A rename that failed before it did anything, with a look that fails: unknown too.
    files.faults.clear();
    files.faults.fail(Step::Rename, When::Before);
    files.faults.fail(Step::Look, When::Before);
    assert!(matches!(
        files.write(SECRET, &Secret::new("newest")),
        Outcome::Unknown(_)
    ));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"newer"[..]));
}

/// A sync of a directory that fails after the rename is a commit whose sync carries its error.
/// Break: answer `Uncommitted` where a sync of the chain fails.
#[test]
fn a_failed_sync_after_the_rename_is_a_commit_with_its_error() {
    for step in [Step::SyncNode, Step::SyncSecrets, Step::SyncRoot] {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), b"old", 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(step, When::Before);
        let (_, synced) = committed(files.write(SECRET, &Secret::new("new")));
        assert_eq!(
            synced,
            Err(Failed {
                step,
                cause: Cause::System(Some(INJECTED)),
            })
        );
        assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"new"[..]));
    }
}

/// A directory that a failed attempt made is synced by the next write that succeeds, as each
/// write syncs the whole chain. A directory whose mode could not be set is removed.
/// Break: sync `secrets/` and the state root only where this write made a directory.
#[test]
fn each_write_syncs_the_whole_chain_also_after_a_failed_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::SyncRoot, When::Before);
    let (_, synced) = committed(files.write(SECRET, &Secret::new("first")));
    assert!(synced.is_err());

    files.faults.clear();
    let (_, synced) = committed(files.write(SECRET, &Secret::new("first")));
    assert_eq!(synced, Ok(()));
    let seen = files.faults.seen();
    assert!(
        !seen.contains(&Step::MakeDirectory),
        "the directories were there"
    );
    for step in [Step::SyncNode, Step::SyncSecrets, Step::SyncRoot] {
        assert!(seen.contains(&step), "{step:?} in {seen:?}");
    }

    // A failure after the mkdir leaves the directory as it is, and the next write takes it.
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::MakeDirectory, When::After);
    let failed = uncommitted(files.write(SECRET, &Secret::new("first")));
    assert_eq!(failed.step, Step::MakeDirectory);
    assert_eq!(mode(&dir.path().join("secrets")), 0o700);
    assert!(!node(dir.path()).exists());
    files.faults.clear();
    assert_eq!(
        committed(files.write(SECRET, &Secret::new("first"))).1,
        Ok(())
    );
    assert_eq!(mode(&node(dir.path())), 0o700);
}
/// A directory that another process puts at the name between the mkdir of a write and its open is
/// judged as it is: with mode 0755 or 0500 it is refused, its mode stays, nothing removes it, and
/// no secret goes into it. The control with no swap writes the value.
/// Break: set the mode of a directory that the write found after its mkdir.
#[test]
fn a_directory_swapped_in_after_the_mkdir_is_refused_as_it_is() {
    for swapped_mode in [0o755, 0o500] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("secrets")).unwrap();
        set_mode(&dir.path().join("secrets"), 0o700);
        let files = Files::new(dir.path().to_owned());
        let swapped = node(dir.path());
        files.faults.after_step(Step::MakeDirectory, move || {
            std::fs::remove_dir(&swapped).unwrap();
            std::fs::create_dir(&swapped).unwrap();
            set_mode(&swapped, swapped_mode);
        });
        let failed = uncommitted(files.write(SECRET, &Secret::new("new")));
        assert_eq!(
            failed.cause,
            Cause::Judged(SecretFault::DirectoryWrongMode),
            "{swapped_mode:o}"
        );
        assert_eq!(mode(&node(dir.path())), swapped_mode);
        // Owner write is back for the looks of the test; the code changed nothing.
        set_mode(&node(dir.path()), 0o700);
        assert!(!file(dir.path()).exists(), "{swapped_mode:o}");
        assert!(!temporary(dir.path()).exists(), "{swapped_mode:o}");
    }

    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    assert_eq!(
        committed(files.write(SECRET, &Secret::new("new"))).1,
        Ok(())
    );
    assert_eq!(mode(&node(dir.path())), 0o700);
}

/// A retry of the same write ends in the same state, even over a temporary file that a stopped
/// write left.
/// Break: skip the removal of a leftover temporary file (the create then fails).
#[test]
fn a_retry_of_the_same_write_ends_in_the_same_state() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    assert_eq!(
        committed(files.write(SECRET, &Secret::new("same"))).1,
        Ok(())
    );
    std::fs::write(temporary(dir.path()), b"half").unwrap();
    assert_eq!(
        committed(files.write(SECRET, &Secret::new("same"))).1,
        Ok(())
    );
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"same"[..]));
    assert_eq!(mode(&file(dir.path())), 0o600);
    assert!(!temporary(dir.path()).exists());
    assert_eq!(value(&read_back(&files)), Some("same"));
}

/// A clear of nothing still syncs, a sync that fails is in the answer, a removal that gave an
/// error after it took is a commit, and one whose look fails is unknown.
/// Break: skip the sync where nothing was removed, or treat every error of the unlink as no change.
#[test]
fn a_clear_and_its_three_results() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    // No directory at all.
    assert_eq!(committed(files.clear(SECRET)), (false, Ok(())));

    made(dir.path());
    files.faults.clear();
    assert_eq!(committed(files.clear(SECRET)), (false, Ok(())));
    assert!(files.faults.seen().contains(&Step::SyncNode));

    files.faults.fail(Step::SyncNode, When::Before);
    let (removed, synced) = committed(files.clear(SECRET));
    assert!(!removed);
    assert_eq!(synced.map_err(|failed| failed.step), Err(Step::SyncNode));

    files.faults.clear();
    put(dir.path(), b"old", 0o600);
    files.faults.fail(Step::Remove, When::After);
    assert_eq!(committed(files.clear(SECRET)), (true, Ok(())));
    assert!(!file(dir.path()).exists());

    files.faults.clear();
    put(dir.path(), b"old", 0o600);
    files.faults.fail(Step::Remove, When::Before);
    assert_eq!(uncommitted(files.clear(SECRET)).step, Step::Remove);
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"old"[..]));

    files.faults.fail(Step::Look, When::Before);
    assert!(matches!(files.clear(SECRET), Outcome::Unknown(_)));
}

/// Each file that fails a check is unreadable with its word, not absent, and its bytes are in no
/// answer.
/// Break: open without `O_NOFOLLOW`, or check the mode as a mask of the bits for others.
#[test]
fn a_file_that_fails_a_check_is_unreadable_not_absent() {
    let marker = "MARKER-51c9";
    type Setup = fn(&Path, &str);
    let cases: [(&str, Setup, SecretFault); 10] = [
        (
            "mode 0644",
            |root, marker| put(root, marker.as_bytes(), 0o644),
            SecretFault::WrongMode,
        ),
        (
            "mode 0400",
            |root, marker| put(root, marker.as_bytes(), 0o400),
            SecretFault::WrongMode,
        ),
        (
            "a link",
            |root, marker| {
                made(root);
                let target = root.join("target");
                std::fs::write(&target, marker).unwrap();
                set_mode(&target, 0o600);
                std::os::unix::fs::symlink(&target, file(root)).unwrap();
            },
            SecretFault::Link,
        ),
        (
            "a directory",
            |root, _| {
                made(root);
                std::fs::create_dir(file(root)).unwrap();
            },
            SecretFault::NotAFile,
        ),
        (
            "a FIFO",
            |root, _| {
                made(root);
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    file(root),
                    FileType::Fifo,
                    Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
            },
            SecretFault::NotAFile,
        ),
        (
            "a socket",
            |root, _| {
                made(root);
                let socket = std::os::unix::net::UnixListener::bind(file(root)).unwrap();
                // The name stays after the listener goes.
                drop(socket);
            },
            SecretFault::NotAFile,
        ),
        ("empty", |root, _| put(root, b"", 0o600), SecretFault::Empty),
        (
            "1025 bytes",
            |root, marker| put(root, marker.repeat(100).as_bytes()[..1025].as_ref(), 0o600),
            SecretFault::TooLarge,
        ),
        (
            "not UTF-8",
            |root, marker| put(root, &[marker.as_bytes(), &[0xff]].concat(), 0o600),
            SecretFault::NotUtf8,
        ),
        (
            "a line break",
            |root, marker| put(root, format!("{marker}\n").as_bytes(), 0o600),
            SecretFault::BadCharacter,
        ),
    ];
    for (case, setup, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        setup(dir.path(), marker);
        let files = Files::new(dir.path().to_owned());
        let held = read_back(&files);
        assert_eq!(fault(&held), Some(expected), "{case}");
        assert!(!format!("{held:?}").contains(marker), "{case}");
        assert_eq!(fault(&files.read(SECRET)), Some(expected), "{case}");
    }
    // The control: the same bytes, at 0600, read.
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), marker.as_bytes(), 0o600);
    assert_eq!(
        value(&read_back(&Files::new(dir.path().to_owned()))),
        Some(marker)
    );
}

/// The owner and the mode, judged apart from the file, so a test can name an owner it cannot make.
/// Break: take root as an owner beside the service account.
#[test]
fn the_judges_take_the_service_account_and_the_exact_modes_alone() {
    assert_eq!(judge_file(true, 998, 0o100600, 1, 998), Ok(()));
    assert_eq!(
        judge_file(true, 0, 0o100600, 1, 998),
        Err(SecretFault::WrongOwner)
    );
    assert_eq!(
        judge_file(true, 1000, 0o100600, 1, 998),
        Err(SecretFault::WrongOwner)
    );
    assert_eq!(judge_file(true, 0, 0o100600, 1, 0), Ok(()));
    assert_eq!(
        judge_file(true, 998, 0o104600, 1, 998),
        Err(SecretFault::WrongMode)
    );
    assert_eq!(
        judge_file(false, 998, 0o600, 1, 998),
        Err(SecretFault::NotAFile)
    );
    assert_eq!(judge_file(true, 998, 0o600, 1024, 998), Ok(()));
    assert_eq!(
        judge_file(true, 998, 0o600, 1025, 998),
        Err(SecretFault::TooLarge)
    );
    assert_eq!(judge_directory(998, 0o40700, 998), Ok(()));
    assert_eq!(
        judge_directory(0, 0o40700, 998),
        Err(SecretFault::DirectoryWrongOwner)
    );
    assert_eq!(
        judge_directory(998, 0o40750, 998),
        Err(SecretFault::DirectoryWrongMode)
    );
    assert_eq!(
        judge_directory(998, 0o40500, 998),
        Err(SecretFault::DirectoryWrongMode)
    );
}

/// A directory of the secrets that fails a check makes every name unreadable. A write into it is
/// refused, writes nothing, and repairs nothing.
/// Break: set the mode of an existing directory, or skip the check of `secrets/`.
#[test]
fn a_directory_that_fails_a_check_is_neither_read_nor_repaired() {
    type Setup = fn(&Path);
    let cases: [(&str, Setup, SecretFault); 4] = [
        (
            "node 0755",
            |root| set_mode(&node(root), 0o755),
            SecretFault::DirectoryWrongMode,
        ),
        (
            "secrets 0755",
            |root| set_mode(&root.join("secrets"), 0o755),
            SecretFault::DirectoryWrongMode,
        ),
        (
            "node a link",
            |root| {
                let elsewhere = root.join("elsewhere");
                std::fs::rename(node(root), &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, node(root)).unwrap();
            },
            SecretFault::DirectoryLink,
        ),
        (
            "node a file",
            |root| {
                std::fs::remove_dir_all(node(root)).unwrap();
                std::fs::write(node(root), b"").unwrap();
            },
            SecretFault::DirectoryNotADirectory,
        ),
    ];
    for (case, setup, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), b"old", 0o600);
        std::fs::write(temporary(dir.path()), b"half").unwrap();
        setup(dir.path());
        let files = Files::new(dir.path().to_owned());
        let opened = files.open();
        assert_eq!(
            fault(&opened.held[SECRET.index()]),
            Some(expected),
            "{case}"
        );
        assert!(opened.removed.is_empty(), "{case}");
        let failed = uncommitted(files.write(SECRET, &Secret::new("new")));
        assert_eq!(failed.cause, Cause::Judged(expected), "{case}");
        assert!(
            matches!(files.clear(SECRET), Outcome::Uncommitted(_)),
            "{case}"
        );
        if case != "node a file" {
            // Nothing was written through the link, nothing removed, and no mode repaired.
            let real = match case {
                "node a link" => dir.path().join("elsewhere"),
                _ => node(dir.path()),
            };
            assert_eq!(
                std::fs::read(real.join("tls_pkcs12_password")).unwrap(),
                b"old"
            );
            assert!(real.join(".tls_pkcs12_password.tmp").exists(), "{case}");
        }
        if case == "node 0755" {
            assert_eq!(mode(&node(dir.path())), 0o755);
        }
        if case == "secrets 0755" {
            assert_eq!(mode(&dir.path().join("secrets")), 0o755);
        }
    }
}

/// A start removes the temporary file that a stopped write left, never reads it as the value, and
/// leaves a file it does not know.
/// Break: skip the removal, or remove each file of the directory.
#[test]
fn a_start_removes_a_stopped_write_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    std::fs::write(temporary(dir.path()), b"half of a ne").unwrap();
    std::fs::write(node(dir.path()).join("other"), b"kept").unwrap();
    let opened = Files::new(dir.path().to_owned()).open();
    assert_eq!(opened.removed, vec![SECRET]);
    assert!(opened.left.is_empty());
    assert_eq!(value(&opened.held[SECRET.index()]), Some("old"));
    assert!(!temporary(dir.path()).exists());
    assert!(node(dir.path()).join("other").exists());
}

/// A write that fails after its file was written, with a clean-up that fails too, leaves the
/// temporary file. The next start removes it and reads the value of before.
/// Break: read the temporary file at a start where the file of the secret is missing.
#[test]
fn a_failed_clean_up_leaves_a_file_that_the_start_removes() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::SyncFile, When::Before);
    files.faults.fail(Step::CleanUp, When::Before);
    uncommitted(files.write(SECRET, &Secret::new("new")));
    assert_eq!(std::fs::read(temporary(dir.path())).unwrap(), b"new");

    let opened = Files::new(dir.path().to_owned()).open();
    assert_eq!(opened.removed, vec![SECRET]);
    assert_eq!(value(&opened.held[SECRET.index()]), Some("old"));
    assert!(!temporary(dir.path()).exists());
}

/// The whole space: each start state, each change, and each fault. The disk holds the state of
/// before or the state after, never a third one, as the answer says, and no temporary file stays.
/// Break: rename before the sync of the file (a fault of the sync then leaves the new value).
#[test]
fn every_fault_leaves_the_old_state_or_the_new_one() {
    #[derive(Clone, Copy, Debug)]
    enum Start {
        Unset,
        Set,
        Unreadable,
    }
    let steps = [
        Step::OpenRoot,
        Step::OpenDirectory,
        Step::RemoveLeftover,
        Step::Create,
        Step::Write,
        Step::SyncFile,
        Step::Rename,
        Step::Remove,
        Step::SyncNode,
        Step::SyncSecrets,
        Step::SyncRoot,
    ];
    for start in [Start::Unset, Start::Set, Start::Unreadable] {
        for write in [true, false] {
            for fault in std::iter::once(None).chain(steps.map(Some)) {
                let dir = tempfile::tempdir().unwrap();
                made(dir.path());
                match start {
                    Start::Unset => {}
                    Start::Set => put(dir.path(), b"old", 0o600),
                    Start::Unreadable => put(dir.path(), b"old", 0o644),
                }
                let before = on_disk(dir.path());
                let files = Files::new(dir.path().to_owned());
                if let Some(step) = fault {
                    files.faults.fail(step, When::Before);
                }
                let (after, commit) = match write {
                    true => (
                        Some(b"new".to_vec()),
                        match files.write(SECRET, &Secret::new("new")) {
                            Outcome::Committed { .. } => Some(true),
                            Outcome::Uncommitted(_) => Some(false),
                            Outcome::Unknown(_) => None,
                        },
                    ),
                    false => (
                        None,
                        match files.clear(SECRET) {
                            Outcome::Committed { .. } => Some(true),
                            Outcome::Uncommitted(_) => Some(false),
                            Outcome::Unknown(_) => None,
                        },
                    ),
                };
                let now = on_disk(dir.path());
                let case = format!("{start:?} write={write} {fault:?}");
                match commit {
                    Some(true) => assert_eq!(now, after, "{case}"),
                    Some(false) => assert_eq!(now, before, "{case}"),
                    None => panic!("no look failed, so nothing is unknown: {case}"),
                }
                assert!(!temporary(dir.path()).exists(), "{case}");
            }
        }
    }
}

/// The files of a root opened once, as `tadoru secret set` holds it: a root renamed after the open
/// still gets the write, the read and the clear, and the directory now at its old path gets
/// nothing (11.07 task 10, review SS-P-001). Break: `walk` by a path in place of the descriptor.
#[test]
fn files_of_an_opened_root_follow_the_root_and_not_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let moved = dir.path().join("moved");
    std::fs::create_dir(&path).unwrap();
    let root = rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    std::fs::rename(&path, &moved).unwrap();
    std::fs::create_dir(&path).unwrap();
    let files = Files::at(root);

    let written = files.write(SECRET, &Secret::new("opened"));
    assert!(
        matches!(written, Outcome::Committed { synced: Ok(()), .. }),
        "{written:?}"
    );
    assert_eq!(on_disk(&moved).as_deref(), Some(&b"opened"[..]));
    assert_eq!(value(&files.read(SECRET)), Some("opened"));
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);

    let cleared = files.clear(SECRET);
    assert!(
        matches!(
            cleared,
            Outcome::Committed {
                done: true,
                synced: Ok(())
            }
        ),
        "{cleared:?}"
    );
    assert_eq!(on_disk(&moved), None);
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
}
