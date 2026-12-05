//! The store under a umask that takes the bit of reading away from the owner too, so that no
//! descriptor for reading opens a directory that the store just made. The store then refuses to
//! make it, changes no mode, and leaves nothing in place. Each test runs its check in a child under
//! umask 477, and the child writes a mark, so a child that ran no test fails the parent.

use super::*;

/// The variable that names the mark of a child, and tells it that it is the child.
const MARK: &str = "TADORU_IDENTITY_UMASK_MARK";

/// The words of the refusal of a new directory under such a umask.
const UMASK_WORDS: &str =
    "Run the server under a umask that keeps the owner's right to read, such as 077";

/// Run `check` in a child of this test binary under umask 477, where `test` is the full name of
/// the test that calls this. In the child, `check` runs and the mark is written after it.
fn under_umask(test: &str, check: impl FnOnce()) {
    if let Some(mark) = std::env::var_os(MARK) {
        check();
        std::fs::write(mark, "ran\n").unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("mark");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 477 && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet")
        .arg(std::env::current_exe().unwrap())
        .arg(test)
        .env(MARK, &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child said {status}");
    assert!(mark.exists(), "the child ran no test");
}

/// Whether the umask leaves the server a new directory that it cannot read. Root opens a directory
/// with no bit of reading for reading anyway, so the store makes it there as under any umask.
fn refused_under_the_umask() -> bool {
    let refused = !rustix::process::geteuid().is_root();
    if !refused {
        eprintln!("skipped: root reads a directory that the umask left unreadable");
    }
    refused
}

/// A state root of mode 0700, which the umask cannot narrow.
fn state_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    root
}

/// Make `pki/` and the store of `root` at mode 0700, as a server under another umask left them.
fn premade_store(root: &Path) -> PathBuf {
    let store = store_of(root);
    std::fs::create_dir_all(&store).unwrap();
    for directory in [root.join("pki"), store.clone()] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    store
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The one new directory of `name` in `dir`, before its rename into place.
fn fresh_in(dir: &Path, name: &str) -> PathBuf {
    let start = format!(".{name}.");
    let found: Vec<String> = names(dir)
        .into_iter()
        .filter(|entry| entry.starts_with(&start) && entry.ends_with(".new"))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    dir.join(&found[0])
}

/// Whether `answer` is the refusal of a new directory under the umask.
fn refused(answer: &Result<Arc<Identity>, MakeError>) -> bool {
    matches!(answer, Err(MakeError::Unwritten(said)) if said.contains(UMASK_WORDS))
}

/// Under the umask, a make refuses each new directory that it cannot read: `pki/`, the store, and
/// the directory of a generation. Each refusal says to keep the owner's right to read, changes no
/// mode, and leaves nothing in place: no directory at its name, no new directory under a name of
/// its own, and no directory of a generation. Breaks: a new directory put in place before its
/// mode, or the removal of a failed generation that opens its directory alone.
#[test]
fn a_new_directory_under_any_umask_is_refused_and_leaves_nothing() {
    under_umask(
        "transfer_identity::tests::umask::a_new_directory_under_any_umask_is_refused_and_leaves_nothing",
        || {
            if !refused_under_the_umask() {
                return;
            }
            // Nothing is there: `pki/` is the first new directory.
            let root = state_root();
            let answer = open(root.path()).ensure(None);
            assert!(refused(&answer), "{answer:?}");
            assert_eq!(names(root.path()), Vec::<String>::new());
            // `pki/` is there: the store is the new directory.
            let root = state_root();
            std::fs::create_dir(root.path().join("pki")).unwrap();
            std::fs::set_permissions(
                root.path().join("pki"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            let answer = open(root.path()).ensure(None);
            assert!(refused(&answer), "{answer:?}");
            assert_eq!(names(&root.path().join("pki")), Vec::<String>::new());
            // Both are there: the directory of a generation is the new one, each time.
            let root = state_root();
            let store = premade_store(root.path());
            let identity = open(root.path());
            for _ in 0..3 {
                let answer = identity.ensure(None);
                assert!(refused(&answer), "{answer:?}");
            }
            assert_eq!(names(&store), ["lock"]);
            assert_eq!(mode(&store.join("lock")), 0o600);
        },
    );
}

/// The lock file has its mode under the umask, so a later open of the store reads it. A process
/// that stops between the make of the lock file and its mode leaves no `lock`, and the next start
/// removes the file that the stop left. Breaks: no `fchmod` of the lock file, or the link of the
/// lock file at `lock` before its mode.
#[test]
fn a_made_lock_is_0600_under_any_umask() {
    under_umask(
        "transfer_identity::tests::umask::a_made_lock_is_0600_under_any_umask",
        || {
            let root = state_root();
            let store = premade_store(root.path());
            let faults = Faults::default();
            faults.strike(Step::LockMode, Fault::Crash, None);
            // The start of the handle takes the flock of the store that is there, so it stops.
            let stopped = open_with(root.path(), faults);
            assert!(
                matches!(stopped.state(), IdentityState::Unopened(_)),
                "{:?}",
                stopped.state()
            );
            drop(stopped);
            assert!(!store.join("lock").exists(), "no lock before its mode");
            assert_eq!(names(&store).len(), 1, "the file of the stop");
            // The start takes the flock, so it makes `lock` and removes the file of the stop.
            let again = open(root.path());
            assert_eq!(names(&store), ["lock"]);
            assert_eq!(mode(&store.join("lock")), 0o600);
            assert!(
                matches!(again.state(), IdentityState::Absent),
                "{:?}",
                again.state()
            );
        },
    );
}

/// A process that stops at the refusal of a new `pki/` or store leaves nothing in place: the new
/// directory stays under its own name, and the next start removes it. Break: no removal at the
/// start of what a stopped make left.
#[test]
fn a_stop_at_the_refusal_of_a_new_directory_leaves_none_in_place() {
    under_umask(
        "transfer_identity::tests::umask::a_stop_at_the_refusal_of_a_new_directory_leaves_none_in_place",
        || {
            if !refused_under_the_umask() {
                return;
            }
            for (premade, name) in [(false, "pki"), (true, "transfer-client")] {
                let root = state_root();
                let above = match premade {
                    true => {
                        let pki = root.path().join("pki");
                        std::fs::create_dir(&pki).unwrap();
                        std::fs::set_permissions(&pki, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        pki
                    }
                    false => root.path().to_path_buf(),
                };
                let faults = Faults::default();
                faults.strike(Step::DirectoryMode, Fault::Crash, None);
                let stopped = open_with(root.path(), faults);
                assert!(
                    matches!(stopped.ensure(None), Err(MakeError::Unwritten(_))),
                    "{name}"
                );
                drop(stopped);
                assert!(!above.join(name).exists(), "{name}: nothing is in place");
                let left = fresh_in(&above, name);
                assert_eq!(mode(&left), 0o300, "{name}");
                let again = open(root.path());
                assert!(!left.exists(), "{name}: the start removed it");
                let answer = again.ensure(None);
                assert!(refused(&answer), "{name}: {answer:?}");
                assert_eq!(names(&above), Vec::<String>::new(), "{name}");
            }
        },
    );
}

/// Root opens a new directory that the umask left with no bit of reading, so as root of a user
/// namespace of its own under umask 477 the store makes the identity whole: `pki/`, the store and
/// the generation are 0700, and `key.pem`, `chain.pem`, `current` and `lock` are 0600. Break: no
/// mode set on a new directory, so the umask leaves it 0300.
#[cfg(target_os = "linux")]
#[test]
fn as_root_under_any_umask_the_modes_are_right() {
    crate::self_signed::tests::mounts::in_a_namespace(
        "transfer_identity::tests::umask::as_root_under_any_umask_the_modes_are_right",
        "477",
        || {
            let root = state_root();
            let made = open(root.path()).ensure(None).unwrap();
            let store = store_of(root.path());
            let generation = store.join(&made.serial);
            for directory in [root.path().join("pki"), store.clone(), generation.clone()] {
                assert_eq!(mode(&directory), 0o700, "{}", directory.display());
            }
            for file in [
                generation.join("key.pem"),
                generation.join("chain.pem"),
                store.join("current"),
                store.join("lock"),
            ] {
                assert_eq!(mode(&file), 0o600, "{}", file.display());
            }
            assert_eq!(pin(&ready(&open(root.path()))), pin(&made));
        },
    );
}
