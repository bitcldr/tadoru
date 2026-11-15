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

/// A directory of the secrets that fails a check makes every name unreadable, and the start
/// removes nothing from it and repairs nothing.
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
        if case != "node a file" {
            // Nothing was read through the link, nothing removed, and no mode repaired.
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
