//! The files of the secrets, on a real directory, with faults for the steps that a test process
//! cannot make fail.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::hooks::*;
use super::*;

const SECRET: NodeSecret = NodeSecret::TlsPkcs12Password;

/// A secret of each directory. Each test of the order of a write, of a clear and of a read runs for
/// both.
const BOTH: [ServerSecret; 2] = [
    ServerSecret::Node(SECRET),
    ServerSecret::Shared(SharedSecret::OidcClientSecret),
];

/// The step of the sync of the directory of `secret`.
fn synced_at(secret: ServerSecret) -> Step {
    match secret {
        ServerSecret::Node(_) => Step::SyncNode,
        ServerSecret::Shared(_) => Step::SyncShared,
    }
}

fn directory(root: &Path, secret: ServerSecret) -> PathBuf {
    let name = match secret {
        ServerSecret::Node(_) => "secrets/node",
        ServerSecret::Shared(_) => "secrets/shared",
    };
    root.join(name)
}

fn file(root: &Path, secret: ServerSecret) -> PathBuf {
    directory(root, secret).join(secret.name())
}

fn temporary(root: &Path, secret: ServerSecret) -> PathBuf {
    directory(root, secret).join(format!(".{secret}.tmp"))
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
fn made(root: &Path, secret: ServerSecret) {
    std::fs::create_dir_all(directory(root, secret)).unwrap();
    set_mode(&root.join("secrets"), 0o700);
    set_mode(&directory(root, secret), 0o700);
}

/// A file of the secret with `bytes`, at `file_mode`.
fn put(root: &Path, secret: ServerSecret, bytes: &[u8], file_mode: u32) {
    made(root, secret);
    std::fs::write(file(root, secret), bytes).unwrap();
    set_mode(&file(root, secret), file_mode);
}

fn on_disk(root: &Path, secret: ServerSecret) -> Option<Vec<u8>> {
    std::fs::read(file(root, secret)).ok()
}

fn value(held: &Held) -> Option<&str> {
    match held {
        Held::Set { value, .. } => Some(value.expose()),
        _ => None,
    }
}

fn read_back(files: &Files, secret: ServerSecret) -> Held {
    held_in(&files.open(), secret).clone()
}

/// What `opened` holds of `secret`.
fn held_in(opened: &Opened, secret: ServerSecret) -> &Held {
    match secret {
        ServerSecret::Node(secret) => &opened.held[secret.index()],
        ServerSecret::Shared(secret) => &opened.shared[secret.index()],
    }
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
    for secret in BOTH {
        // Each value holds a character that only its set, or both, can hold.
        let text = match secret {
            ServerSecret::Node(_) => "pässword",
            ServerSecret::Shared(_) => " ~pass word~",
        };
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        let (changed_at, synced) = committed(files.write(secret, &Secret::new(text)));
        assert_eq!(synced, Ok(()));
        assert!(changed_at.is_some());
        assert_eq!(
            on_disk(dir.path(), secret).as_deref(),
            Some(text.as_bytes())
        );
        assert_eq!(mode(&file(dir.path(), secret)), 0o600);
        assert_eq!(mode(&dir.path().join("secrets")), 0o700);
        assert_eq!(mode(&directory(dir.path(), secret)), 0o700);
        assert!(!temporary(dir.path(), secret).exists());
        assert_eq!(value(&read_back(&files, secret)), Some(text));
        assert!(matches!(
            read_back(&files, secret),
            Held::Set {
                changed_at: Some(_),
                ..
            }
        ));

        let (removed, synced) = committed(files.clear(secret));
        assert!(removed);
        assert_eq!(synced, Ok(()));
        assert!(!file(dir.path(), secret).exists());
        assert!(matches!(read_back(&files, secret), Held::Unset));
    }
}

/// Each step before the commit that fails keeps the value of before, and leaves no temporary
/// file. The control with no fault writes the new value.
/// Break: drop the clean-up after a failure, or rename before the sync of the file.
#[test]
fn a_failure_before_the_rename_keeps_the_value_of_before() {
    for secret in BOTH {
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
            put(dir.path(), secret, b"old", 0o600);
            let files = Files::new(dir.path().to_owned());
            files.faults.fail(step, when);
            let failed = uncommitted(files.write(secret, &Secret::new("new")));
            assert_eq!(failed.step, step);
            assert_eq!(
                on_disk(dir.path(), secret).as_deref(),
                Some(&b"old"[..]),
                "{step:?}"
            );
            assert!(!temporary(dir.path(), secret).exists(), "{step:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, b"old", 0o600);
        let files = Files::new(dir.path().to_owned());
        assert_eq!(
            committed(files.write(secret, &Secret::new("new"))).1,
            Ok(())
        );
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"new"[..]));
    }
}

/// A rename that gave an error after it took is a commit, proved by the inode of the staged file.
/// One whose look at the name fails is unknown, not unwritten.
/// Break: answer `Uncommitted` after every error of the rename.
#[test]
fn a_rename_that_took_is_a_commit_and_one_that_cannot_be_seen_is_unknown() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, b"old", 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(Step::Rename, When::After);
        let (_, synced) = committed(files.write(secret, &Secret::new("new")));
        assert_eq!(synced, Ok(()));
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"new"[..]));

        files.faults.fail(Step::Look, When::Before);
        match files.write(secret, &Secret::new("newer")) {
            Outcome::Unknown(failed) => assert_eq!(failed.step, Step::Rename),
            other => panic!("not unknown: {other:?}"),
        }
        // It did take, which is why only a look could have said so.
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"newer"[..]));

        // A rename that failed before it did anything, with a look that fails: unknown too.
        files.faults.clear();
        files.faults.fail(Step::Rename, When::Before);
        files.faults.fail(Step::Look, When::Before);
        assert!(matches!(
            files.write(secret, &Secret::new("newest")),
            Outcome::Unknown(_)
        ));
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"newer"[..]));
    }
}

/// A sync of a directory that fails after the rename is a commit whose sync carries its error.
/// Break: answer `Uncommitted` where a sync of the chain fails.
#[test]
fn a_failed_sync_after_the_rename_is_a_commit_with_its_error() {
    for secret in BOTH {
        for step in [synced_at(secret), Step::SyncSecrets, Step::SyncRoot] {
            let dir = tempfile::tempdir().unwrap();
            put(dir.path(), secret, b"old", 0o600);
            let files = Files::new(dir.path().to_owned());
            files.faults.fail(step, When::Before);
            let (_, synced) = committed(files.write(secret, &Secret::new("new")));
            assert_eq!(
                synced,
                Err(Failed {
                    step,
                    cause: Cause::System(Some(INJECTED)),
                })
            );
            assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"new"[..]));
        }
    }
}

/// A directory that a failed attempt made is synced by the next write that succeeds, as each
/// write syncs the whole chain. A directory whose mode could not be set is removed.
/// Break: sync `secrets/` and the state root only where this write made a directory.
#[test]
fn each_write_syncs_the_whole_chain_also_after_a_failed_attempt() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(Step::SyncRoot, When::Before);
        let (_, synced) = committed(files.write(secret, &Secret::new("first")));
        assert!(synced.is_err());

        files.faults.clear();
        let (_, synced) = committed(files.write(secret, &Secret::new("first")));
        assert_eq!(synced, Ok(()));
        let seen = files.faults.seen();
        assert!(
            !seen.contains(&Step::MakeDirectory),
            "the directories were there"
        );
        for step in [synced_at(secret), Step::SyncSecrets, Step::SyncRoot] {
            assert!(seen.contains(&step), "{step:?} in {seen:?}");
        }

        // A failure after the mkdir leaves the directory as it is, and the next write takes it.
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(Step::MakeDirectory, When::After);
        let failed = uncommitted(files.write(secret, &Secret::new("first")));
        assert_eq!(failed.step, Step::MakeDirectory);
        assert_eq!(mode(&dir.path().join("secrets")), 0o700);
        assert!(!directory(dir.path(), secret).exists());
        files.faults.clear();
        assert_eq!(
            committed(files.write(secret, &Secret::new("first"))).1,
            Ok(())
        );
        assert_eq!(mode(&directory(dir.path(), secret)), 0o700);
    }
}
/// A directory that another process puts at the name between the mkdir of a write and its open is
/// judged as it is: with mode 0755 or 0500 it is refused, its mode stays, nothing removes it, and
/// no secret goes into it. The control with no swap writes the value.
/// Break: set the mode of a directory that the write found after its mkdir.
#[test]
fn a_directory_swapped_in_after_the_mkdir_is_refused_as_it_is() {
    for secret in BOTH {
        for swapped_mode in [0o755, 0o500] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("secrets")).unwrap();
            set_mode(&dir.path().join("secrets"), 0o700);
            let files = Files::new(dir.path().to_owned());
            let swapped = directory(dir.path(), secret);
            files.faults.after_step(Step::MakeDirectory, move || {
                std::fs::remove_dir(&swapped).unwrap();
                std::fs::create_dir(&swapped).unwrap();
                set_mode(&swapped, swapped_mode);
            });
            let failed = uncommitted(files.write(secret, &Secret::new("new")));
            assert_eq!(
                failed.cause,
                Cause::Judged(SecretFault::DirectoryWrongMode),
                "{swapped_mode:o}"
            );
            assert_eq!(mode(&directory(dir.path(), secret)), swapped_mode);
            // Owner write is back for the looks of the test; the code changed nothing.
            set_mode(&directory(dir.path(), secret), 0o700);
            assert!(!file(dir.path(), secret).exists(), "{swapped_mode:o}");
            assert!(!temporary(dir.path(), secret).exists(), "{swapped_mode:o}");
        }

        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        assert_eq!(
            committed(files.write(secret, &Secret::new("new"))).1,
            Ok(())
        );
        assert_eq!(mode(&directory(dir.path(), secret)), 0o700);
    }
}

/// A retry of the same write ends in the same state, even over a temporary file that a stopped
/// write left.
/// Break: skip the removal of a leftover temporary file (the create then fails).
#[test]
fn a_retry_of_the_same_write_ends_in_the_same_state() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        assert_eq!(
            committed(files.write(secret, &Secret::new("same"))).1,
            Ok(())
        );
        std::fs::write(temporary(dir.path(), secret), b"half").unwrap();
        assert_eq!(
            committed(files.write(secret, &Secret::new("same"))).1,
            Ok(())
        );
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"same"[..]));
        assert_eq!(mode(&file(dir.path(), secret)), 0o600);
        assert!(!temporary(dir.path(), secret).exists());
        assert_eq!(value(&read_back(&files, secret)), Some("same"));
    }
}

/// A clear of nothing still syncs, a sync that fails is in the answer, a removal that gave an
/// error after it took is a commit, and one whose look fails is unknown.
/// Break: skip the sync where nothing was removed, or treat every error of the unlink as no change.
#[test]
fn a_clear_and_its_three_results() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        // No directory at all.
        assert_eq!(committed(files.clear(secret)), (false, Ok(())));

        made(dir.path(), secret);
        files.faults.clear();
        assert_eq!(committed(files.clear(secret)), (false, Ok(())));
        assert!(files.faults.seen().contains(&synced_at(secret)));

        files.faults.fail(synced_at(secret), When::Before);
        let (removed, synced) = committed(files.clear(secret));
        assert!(!removed);
        assert_eq!(synced.map_err(|failed| failed.step), Err(synced_at(secret)));

        files.faults.clear();
        put(dir.path(), secret, b"old", 0o600);
        files.faults.fail(Step::Remove, When::After);
        assert_eq!(committed(files.clear(secret)), (true, Ok(())));
        assert!(!file(dir.path(), secret).exists());

        files.faults.clear();
        put(dir.path(), secret, b"old", 0o600);
        files.faults.fail(Step::Remove, When::Before);
        assert_eq!(uncommitted(files.clear(secret)).step, Step::Remove);
        assert_eq!(on_disk(dir.path(), secret).as_deref(), Some(&b"old"[..]));

        files.faults.fail(Step::Look, When::Before);
        assert!(matches!(files.clear(secret), Outcome::Unknown(_)));
    }
}

/// Each file that fails a check is unreadable with its word, not absent, and its bytes are in no
/// answer.
/// Break: open without `O_NOFOLLOW`, or check the mode as a mask of the bits for others.
#[test]
fn a_file_that_fails_a_check_is_unreadable_not_absent() {
    for secret in BOTH {
        let marker = "MARKER-51c9";
        type Setup = fn(&Path, ServerSecret, &str);
        let cases: &[(&str, Setup, SecretFault)] = &[
            (
                "mode 0644",
                |root, secret, marker| put(root, secret, marker.as_bytes(), 0o644),
                SecretFault::WrongMode,
            ),
            (
                "mode 0400",
                |root, secret, marker| put(root, secret, marker.as_bytes(), 0o400),
                SecretFault::WrongMode,
            ),
            (
                "a link",
                |root, secret, marker| {
                    made(root, secret);
                    let target = root.join("target");
                    std::fs::write(&target, marker).unwrap();
                    set_mode(&target, 0o600);
                    std::os::unix::fs::symlink(&target, file(root, secret)).unwrap();
                },
                SecretFault::Link,
            ),
            (
                "a directory",
                |root, secret, _| {
                    made(root, secret);
                    std::fs::create_dir(file(root, secret)).unwrap();
                },
                SecretFault::NotAFile,
            ),
            // rustix has no `mknodat` on macOS.
            #[cfg(not(target_os = "macos"))]
            (
                "a FIFO",
                |root, secret, _| {
                    made(root, secret);
                    rustix::fs::mknodat(
                        rustix::fs::CWD,
                        file(root, secret),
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
                |root, secret, _| {
                    made(root, secret);
                    let socket =
                        std::os::unix::net::UnixListener::bind(file(root, secret)).unwrap();
                    // The name stays after the listener goes.
                    drop(socket);
                },
                SecretFault::NotAFile,
            ),
            (
                "empty",
                |root, secret, _| put(root, secret, b"", 0o600),
                SecretFault::Empty,
            ),
            (
                "1025 bytes",
                |root, secret, marker| {
                    put(
                        root,
                        secret,
                        marker.repeat(100).as_bytes()[..1025].as_ref(),
                        0o600,
                    )
                },
                SecretFault::TooLarge,
            ),
            (
                "not UTF-8",
                |root, secret, marker| {
                    put(root, secret, &[marker.as_bytes(), &[0xff]].concat(), 0o600)
                },
                SecretFault::NotUtf8,
            ),
            (
                "a line break",
                |root, secret, marker| put(root, secret, format!("{marker}\n").as_bytes(), 0o600),
                SecretFault::BadCharacter,
            ),
        ];
        for &(case, setup, expected) in cases {
            let dir = tempfile::tempdir().unwrap();
            setup(dir.path(), secret, marker);
            let files = Files::new(dir.path().to_owned());
            let held = read_back(&files, secret);
            assert_eq!(fault(&held), Some(expected), "{case}");
            assert!(!format!("{held:?}").contains(marker), "{case}");
            assert_eq!(fault(&files.read(secret)), Some(expected), "{case}");
        }
        // The control: the same bytes, at 0600, read.
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, marker.as_bytes(), 0o600);
        assert_eq!(
            value(&read_back(&Files::new(dir.path().to_owned()), secret)),
            Some(marker)
        );
    }
}

/// A shared secret whose file has a second name does not read, wherever that name is, and it reads
/// again once the name is gone. A secret of the node with a second name reads, as before.
/// Break: leave the count of the names out of the read, or ask it of each secret.
#[test]
fn a_shared_secret_with_a_second_name_does_not_read() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, b"a value", 0o600);
        let second = dir.path().join("elsewhere");
        std::fs::hard_link(file(dir.path(), secret), &second).unwrap();
        let files = Files::new(dir.path().to_owned());
        let expected = matches!(secret, ServerSecret::Shared(_)).then_some(SecretFault::HardLink);
        assert_eq!(fault(&read_back(&files, secret)), expected, "{secret}");
        assert_eq!(fault(&files.read(secret)), expected, "{secret}");
        std::fs::remove_file(&second).unwrap();
        assert_eq!(value(&files.read(secret)), Some("a value"), "{secret}");
    }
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
    for secret in BOTH {
        type Setup = fn(&Path, ServerSecret);
        let cases: [(&str, Setup, SecretFault); 4] = [
            (
                "node 0755",
                |root, secret| set_mode(&directory(root, secret), 0o755),
                SecretFault::DirectoryWrongMode,
            ),
            (
                "secrets 0755",
                |root, _| set_mode(&root.join("secrets"), 0o755),
                SecretFault::DirectoryWrongMode,
            ),
            (
                "node a link",
                |root, secret| {
                    let elsewhere = root.join("elsewhere");
                    std::fs::rename(directory(root, secret), &elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, directory(root, secret)).unwrap();
                },
                SecretFault::DirectoryLink,
            ),
            (
                "node a file",
                |root, secret| {
                    std::fs::remove_dir_all(directory(root, secret)).unwrap();
                    std::fs::write(directory(root, secret), b"").unwrap();
                },
                SecretFault::DirectoryNotADirectory,
            ),
        ];
        for (case, setup, expected) in cases {
            let dir = tempfile::tempdir().unwrap();
            put(dir.path(), secret, b"old", 0o600);
            std::fs::write(temporary(dir.path(), secret), b"half").unwrap();
            setup(dir.path(), secret);
            let files = Files::new(dir.path().to_owned());
            let opened = files.open();
            assert_eq!(fault(held_in(&opened, secret)), Some(expected), "{case}");
            assert!(opened.removed.is_empty(), "{case}");
            let failed = uncommitted(files.write(secret, &Secret::new("new")));
            assert_eq!(failed.cause, Cause::Judged(expected), "{case}");
            assert!(
                matches!(files.clear(secret), Outcome::Uncommitted(_)),
                "{case}"
            );
            if case != "node a file" {
                // Nothing was written through the link, nothing removed, and no mode repaired.
                let real = match case {
                    "node a link" => dir.path().join("elsewhere"),
                    _ => directory(dir.path(), secret),
                };
                assert_eq!(std::fs::read(real.join(secret.name())).unwrap(), b"old");
                assert!(real.join(format!(".{secret}.tmp")).exists(), "{case}");
            }
            if case == "node 0755" {
                assert_eq!(mode(&directory(dir.path(), secret)), 0o755);
            }
            if case == "secrets 0755" {
                assert_eq!(mode(&dir.path().join("secrets")), 0o755);
            }
        }
    }
}

/// A start removes the temporary file that a stopped write left, never reads it as the value, and
/// leaves a file it does not know.
/// Break: skip the removal, or remove each file of the directory.
#[test]
fn a_start_removes_a_stopped_write_and_nothing_else() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, b"old", 0o600);
        std::fs::write(temporary(dir.path(), secret), b"half of a ne").unwrap();
        std::fs::write(directory(dir.path(), secret).join("other"), b"kept").unwrap();
        let opened = Files::new(dir.path().to_owned()).open();
        assert_eq!(opened.removed, vec![secret]);
        assert!(opened.left.is_empty());
        assert_eq!(value(held_in(&opened, secret)), Some("old"));
        assert!(!temporary(dir.path(), secret).exists());
        assert!(directory(dir.path(), secret).join("other").exists());
    }
}

/// A write that fails after its file was written, with a clean-up that fails too, leaves the
/// temporary file. The next start removes it and reads the value of before.
/// Break: read the temporary file at a start where the file of the secret is missing.
#[test]
fn a_failed_clean_up_leaves_a_file_that_the_start_removes() {
    for secret in BOTH {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), secret, b"old", 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(Step::SyncFile, When::Before);
        files.faults.fail(Step::CleanUp, When::Before);
        uncommitted(files.write(secret, &Secret::new("new")));
        assert_eq!(
            std::fs::read(temporary(dir.path(), secret)).unwrap(),
            b"new"
        );

        let opened = Files::new(dir.path().to_owned()).open();
        assert_eq!(opened.removed, vec![secret]);
        assert_eq!(value(held_in(&opened, secret)), Some("old"));
        assert!(!temporary(dir.path(), secret).exists());
    }
}

/// The whole space: each start state, each change, and each fault. The disk holds the state of
/// before or the state after, never a third one, as the answer says, and no temporary file stays.
/// Break: rename before the sync of the file (a fault of the sync then leaves the new value).
#[test]
fn every_fault_leaves_the_old_state_or_the_new_one() {
    for secret in BOTH {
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
            synced_at(secret),
            Step::SyncSecrets,
            Step::SyncRoot,
        ];
        for start in [Start::Unset, Start::Set, Start::Unreadable] {
            for write in [true, false] {
                for fault in std::iter::once(None).chain(steps.map(Some)) {
                    let dir = tempfile::tempdir().unwrap();
                    made(dir.path(), secret);
                    match start {
                        Start::Unset => {}
                        Start::Set => put(dir.path(), secret, b"old", 0o600),
                        Start::Unreadable => put(dir.path(), secret, b"old", 0o644),
                    }
                    let before = on_disk(dir.path(), secret);
                    let files = Files::new(dir.path().to_owned());
                    if let Some(step) = fault {
                        files.faults.fail(step, When::Before);
                    }
                    let (after, commit) = match write {
                        true => (
                            Some(b"new".to_vec()),
                            match files.write(secret, &Secret::new("new")) {
                                Outcome::Committed { .. } => Some(true),
                                Outcome::Uncommitted(_) => Some(false),
                                Outcome::Unknown(_) => None,
                            },
                        ),
                        false => (
                            None,
                            match files.clear(secret) {
                                Outcome::Committed { .. } => Some(true),
                                Outcome::Uncommitted(_) => Some(false),
                                Outcome::Unknown(_) => None,
                            },
                        ),
                    };
                    let now = on_disk(dir.path(), secret);
                    let case = format!("{start:?} write={write} {fault:?}");
                    match commit {
                        Some(true) => assert_eq!(now, after, "{case}"),
                        Some(false) => assert_eq!(now, before, "{case}"),
                        None => panic!("no look failed, so nothing is unknown: {case}"),
                    }
                    assert!(!temporary(dir.path(), secret).exists(), "{case}");
                }
            }
        }
    }
}

/// The files of a root opened once, as `tadoru secret set` holds it: a root renamed after the open
/// still gets the write, the read and the clear, and the directory now at its old path gets
/// nothing. Break: `walk` by a path in place of the descriptor.
#[test]
fn files_of_an_opened_root_follow_the_root_and_not_its_path() {
    for secret in BOTH {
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

        let written = files.write(secret, &Secret::new("opened"));
        assert!(
            matches!(written, Outcome::Committed { synced: Ok(()), .. }),
            "{written:?}"
        );
        assert_eq!(on_disk(&moved, secret).as_deref(), Some(&b"opened"[..]));
        assert_eq!(value(&files.read(secret)), Some("opened"));
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);

        let cleared = files.clear(secret);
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
        assert_eq!(on_disk(&moved, secret), None);
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    }
}

/// A character outside printable ASCII is read of a secret of the node, and makes a shared secret
/// unreadable, with nothing of it in the answer.
/// Break: read a shared file by the rule of the node.
#[test]
fn a_shared_file_holds_printable_ascii_alone() {
    let shared = BOTH[1];
    for bytes in ["MARKER-ü", "MARKER-\u{7f}", "MARKER-\t"] {
        let dir = tempfile::tempdir().unwrap();
        for secret in BOTH {
            put(dir.path(), secret, bytes.as_bytes(), 0o600);
        }
        let opened = Files::new(dir.path().to_owned()).open();
        assert_eq!(value(held_in(&opened, BOTH[0])), Some(bytes));
        let held = held_in(&opened, shared);
        assert_eq!(fault(held), Some(SecretFault::BadCharacter), "{bytes:?}");
        assert!(!format!("{held:?}").contains("MARKER"), "{bytes:?}");
    }
}

/// A file with the name of one set in the directory of the other is no secret: nothing reads it and
/// nothing removes it.
/// Break: read both sets from one directory.
#[test]
fn a_file_in_the_directory_of_the_other_set_is_no_secret() {
    let [node, shared] = BOTH;
    let dir = tempfile::tempdir().unwrap();
    for secret in BOTH {
        made(dir.path(), secret);
    }
    let swapped = [
        directory(dir.path(), node).join(shared.name()),
        directory(dir.path(), shared).join(node.name()),
    ];
    for path in &swapped {
        std::fs::write(path, b"elsewhere").unwrap();
        set_mode(path, 0o600);
    }
    let files = Files::new(dir.path().to_owned());
    for secret in BOTH {
        assert!(matches!(read_back(&files, secret), Held::Unset), "{secret}");
        assert!(matches!(files.read(secret), Held::Unset), "{secret}");
        assert_eq!(files.present(secret), Ok(false), "{secret}");
        assert_eq!(committed(files.clear(secret)), (false, Ok(())), "{secret}");
    }
    assert!(swapped.iter().all(|path| path.exists()));
}

/// A directory that fails a check makes its own names unreadable and no other: the other directory
/// is read, its leftover goes, and it takes a write. `secrets/` itself stops both.
/// Break: end the read of a start at the first directory that fails.
#[test]
fn a_bad_directory_of_one_set_leaves_the_other_readable() {
    let wrong = Some(SecretFault::DirectoryWrongMode);
    for (bad, good) in [(BOTH[0], BOTH[1]), (BOTH[1], BOTH[0])] {
        let dir = tempfile::tempdir().unwrap();
        for secret in BOTH {
            put(dir.path(), secret, b"old", 0o600);
            std::fs::write(temporary(dir.path(), secret), b"half").unwrap();
        }
        set_mode(&directory(dir.path(), bad), 0o755);
        let files = Files::new(dir.path().to_owned());
        let opened = files.open();
        assert_eq!(fault(held_in(&opened, bad)), wrong, "{bad}");
        assert_eq!(value(held_in(&opened, good)), Some("old"), "{bad}");
        assert_eq!(opened.removed, vec![good]);
        assert!(temporary(dir.path(), bad).exists());
        assert!(!temporary(dir.path(), good).exists());
        assert_eq!(committed(files.write(good, &Secret::new("new"))).1, Ok(()));

        set_mode(&dir.path().join("secrets"), 0o755);
        let opened = files.open();
        for secret in BOTH {
            assert_eq!(fault(held_in(&opened, secret)), wrong, "{secret}");
        }
    }
}

/// A backup beside a write that is held after it made its temporary file carries the value in force
/// and not that file. A restore of it over directories of another mode gives a file that a start
/// reads, for each directory.
/// Break: carry the temporary file, or leave a directory at 02700 as it is.
#[test]
fn a_backup_beside_a_held_write_restores_the_value_in_force() {
    use state::backup::{Carry, PinnedRoot, What, put_in_place, stage, write};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(root.join("generations/1")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    std::fs::write(root.join("generations/current"), "1").unwrap();
    drop(state::state_file::open_at_start(&root, &mut |_| {}).unwrap());
    state::prune_lock::PruneLock::make(&root).unwrap();
    for secret in BOTH {
        put(&root, secret, b"in force", 0o600);
    }
    let what = What {
        carry: Carry::Everything,
        state_root: root.clone(),
        telemetry: false,
        passphrase: Some(Secret::new("a long enough passphrase")),
        revision: tadoru_core::Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    for secret in BOTH {
        let archive = dir.path().join(format!("{secret}.tar.gz"));
        let files = std::sync::Arc::new(Files::new(root.clone()));
        let (reached, release) = files.faults.hold(Step::Write);
        let writer = std::sync::Arc::clone(&files);
        let held = std::thread::spawn(move || writer.write(secret, &Secret::new("next")));
        reached.blocking_recv().unwrap();
        assert!(temporary(&root, secret).exists());
        let backed = write(&what, &archive);
        release.send(()).unwrap();
        committed(held.join().unwrap()).1.unwrap();
        let manifest = backed.unwrap().manifest;
        let carried: Vec<_> = manifest.entries.iter().map(|entry| &entry.path).collect();
        let relative = |path: PathBuf| path.strip_prefix(&root).unwrap().to_owned();
        assert!(carried.contains(&&relative(file(&root, secret))));
        assert!(!carried.contains(&&relative(temporary(&root, secret))));

        for (directory, mode) in BOTH
            .map(|at| directory(&root, at))
            .iter()
            .zip([0o2700, 0o755])
        {
            set_mode(directory, mode);
        }
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        put_in_place(&staged, &PinnedRoot::open(&root).unwrap()).unwrap();
        for secret in BOTH {
            assert_eq!(
                value(&read_back(&files, secret)),
                Some("in force"),
                "{secret}"
            );
        }
    }
}

fn root_handle(root: &Path) -> OwnedFd {
    rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap()
}

fn placed_value(read: &PlacedRead) -> Option<&str> {
    match read {
        PlacedRead::Held(held) => value(held),
        PlacedRead::Directory(_) => None,
    }
}

fn placed_fault(read: &PlacedRead) -> Option<SecretFault> {
    match read {
        PlacedRead::Held(held) => fault(held),
        PlacedRead::Directory(fault) => Some(*fault),
    }
}

/// A staged file of mode 0644 reads as it will once placed at mode 0600. A link, an empty file and
/// a value with a bad character are refused with their words, as a start refuses them. Break: judge
/// the mode of the staged file now, and the first read is `WrongMode`.
#[test]
fn a_staged_password_reads_with_the_mode_of_its_placement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    made(&root, BOTH[0]);
    let staged = dir.path().join("staged");
    std::fs::write(&staged, "secret").unwrap();
    set_mode(&staged, 0o644);
    let handle = root_handle(&root);
    let read = read_placed(&handle, &staged, 0o600, SECRET);
    assert_eq!(placed_value(&read), Some("secret"), "{read:?}");

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&staged, &link).unwrap();
    let empty = dir.path().join("empty");
    std::fs::write(&empty, "").unwrap();
    let bad = dir.path().join("bad");
    std::fs::write(&bad, "a\nb").unwrap();
    for (path, expected) in [
        (&link, SecretFault::Link),
        (&empty, SecretFault::Empty),
        (&bad, SecretFault::BadCharacter),
    ] {
        let read = read_placed(&handle, path, 0o600, SECRET);
        assert_eq!(placed_fault(&read), Some(expected), "{path:?}");
    }
}

/// The directories of the secrets are judged as the placement leaves them. `secrets/node` at mode
/// 0755 or 02700 reads, since the restore sets it to 0700, and so does a state root with no
/// `secrets/`. A link at `secrets`, and a directory of another user, refuse. Break: judge a directory
/// by the mode that it has now.
#[test]
fn the_directories_of_a_staged_password_are_judged_as_the_placement_leaves_them() {
    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("staged");
    std::fs::write(&staged, "secret").unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let read = read_placed(&root_handle(&root), &staged, 0o600, SECRET);
    assert_eq!(placed_value(&read), Some("secret"), "{read:?}");

    made(&root, BOTH[0]);
    set_mode(&directory(&root, BOTH[0]), 0o755);
    let read = read_placed(&root_handle(&root), &staged, 0o600, SECRET);
    assert_eq!(placed_value(&read), Some("secret"), "{read:?}");
    set_mode(&directory(&root, BOTH[0]), 0o2700);
    let read = read_placed(&root_handle(&root), &staged, 0o600, SECRET);
    assert_eq!(placed_value(&read), Some("secret"), "{read:?}");
    set_mode(&directory(&root, BOTH[0]), 0o700);
    let read = read_placed_as(&root_handle(&root), &staged, (0o600, SECRET), service() + 1);
    assert_eq!(placed_fault(&read), Some(SecretFault::DirectoryWrongOwner));

    let linked = dir.path().join("linked");
    std::fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink(root.join("secrets"), linked.join("secrets")).unwrap();
    let read = read_placed(&root_handle(&linked), &staged, 0o600, SECRET);
    assert_eq!(placed_fault(&read), Some(SecretFault::DirectoryLink));
}

/// The files of an owner stay those of the root that it holds, where the path of its take is a link
/// that names another root later. A link that moved before the open is refused. Break: keep the path
/// as it was given, or leave out the compare.
#[test]
fn the_files_of_an_owner_follow_no_link_that_moves() {
    let base = tempfile::tempdir().unwrap();
    let (first, other) = (base.path().join("first"), base.path().join("other"));
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&other).unwrap();
    let link = base.path().join("state");
    std::os::unix::fs::symlink(&first, &link).unwrap();
    let owner = state::owner::testing::take(&link).unwrap();
    let files = Files::of_owner(&owner).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&other, &link).unwrap();
    assert_eq!(files.state_root(), first.canonicalize().unwrap());
    let root = std::fs::File::from(files.open_root().unwrap());
    let found = root.metadata().unwrap();
    assert_eq!((found.dev(), found.ino()), owner.root());
    let step = Files::of_owner(&owner).err().map(|failed| failed.step);
    assert_eq!(step, Some(Step::RootMoved));
}
