//! Restores of a node whose revision names a PKCS #12 file, through the real backup and the real
//! restore: each call of the setup check refuses before any change. `p256.p12` opens with
//! `secret`.

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_checking;
use front::certificates::testing::fixture;
use front::secrets::{Files, Outcome};
use tadoru_core::{NodeSecret, Secret};

/// The path of the password in a state root.
const P: &str = "secrets/node/tls_pkcs12_password";

/// A node whose running revision names a PKCS #12 file, and an archive of it with a passphrase.
struct Node {
    _dir: tempfile::TempDir,
    roots: Roots,
    archive: PathBuf,
    passphrase: PathBuf,
}

/// An adopted node whose revision names the file that `file` gives below the folder of the test,
/// with the password `archived` set where it is some, backed up with a passphrase. `before` runs on
/// the node before the backup.
fn node_with(
    file: impl FnOnce(&Path, &Roots) -> PathBuf,
    archived: Option<&str>,
    before: impl FnOnce(&Roots),
) -> Node {
    let (dir, roots) = adopted();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let file = file(&base, &roots);
    named(&roots, &file);
    if let Some(value) = archived {
        put(&roots, value);
    }
    before(&roots);
    let passphrase = base.join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let archive = base.join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    Node {
        _dir: dir,
        roots,
        archive,
        passphrase,
    }
}

/// A revision that names `file` as the PKCS #12 file of the node.
fn named(roots: &Roots, file: &Path) {
    let manager = ConfigManager::open(roots).unwrap();
    let command = config::Command {
        id: config::CommandId::new("pkcs12").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("node.toml"),
            content: format!("tls_pkcs12_file = '{}'\n", file.display()),
        },
    };
    manager.submit(command, UnixSeconds::new(150)).unwrap();
}

/// The password here set to `value`, as the secret task writes it.
fn put(roots: &Roots, value: &str) {
    let written = Files::new(roots.state.path.clone()).write(
        NodeSecret::TlsPkcs12Password,
        &Secret::new(value.to_owned()),
    );
    assert!(
        matches!(written, Outcome::Committed { synced: Ok(()), .. }),
        "{written:?}"
    );
}

/// The password here, as its file holds it.
fn here(roots: &Roots) -> Option<String> {
    std::fs::read_to_string(roots.state.path.join(P)).ok()
}

/// The file `name` of the fixtures at `path`, at mode 0600.
fn bundle(path: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, fixture(name)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
}

/// A run of the restore of `node`, with the passphrase where `passphrase` says so, and its report.
fn run_with(node: &Node, passphrase: bool, yes: bool) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let ran = restore_checking(
        &node.roots,
        &node.archive,
        passphrase.then_some(node.passphrase.as_path()),
        yes,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
        ),
        &mut report,
    );
    (ran, String::from_utf8(report).unwrap())
}

fn run(node: &Node, yes: bool) -> (Result<(), String>, String) {
    run_with(node, true, yes)
}

fn marked(node: &Node) -> bool {
    state::backup::unfinished(&node.roots.state.path)
}

/// The four calls of the setup check refuse in turn, each with the sentence of the supported
/// setup. At the call by path and the call after the claim, the run changes nothing of the state
/// root: no staging folder, no kept list, no mark. The call under the prune, before the
/// publication, and the call before the mark end in "Nothing was replaced.", with no mark. Breaks:
/// drop the call under the prune, and the third run finishes; call the check after the staging.
#[test]
fn each_call_of_the_setup_check_refuses_before_any_change() {
    let refusal = || {
        Err(state::backup::Unsupported::FoldsCase {
            root: state::backup::Root::State,
            path: PathBuf::from("/srv/state"),
        })
    };
    let ok = || Ok(state::backup::Setup::for_tests([false, false]));
    for call in 0..4 {
        let node = node_with(
            |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
            Some("secret"),
            |_| {},
        );
        for at in 0..=call {
            state::backup::set_setup_for_tests(match at == call {
                true => refusal(),
                false => ok(),
            });
        }
        let (ran, _) = run(&node, true);
        let refused = ran.unwrap_err();
        let end = match call {
            0 | 1 => "Nothing was changed.",
            _ => "Nothing was replaced.",
        };
        assert!(
            refused.starts_with("this restore is refused: the volume of the state root")
                && refused.contains("A restore supports this setup:")
                && refused.ends_with(end),
            "call {call}: {refused}"
        );
        assert!(!marked(&node), "call {call}");
        if call < 2 {
            let staged = std::fs::read_dir(&node.roots.state.path)
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(state::backup::staging::RESTORE_PREFIX)
                });
            assert!(!staged, "call {call}: a staging folder");
            assert!(
                !state::backup::kept_list::path(&node.roots.state.path).exists(),
                "call {call}: a kept list"
            );
        }
        assert_eq!(here(&node.roots).as_deref(), Some("secret"), "call {call}");
    }
}

/// The call under the prune runs on the way that only finishes a publication of the same
/// selection, which builds nothing: a run cut right after the marker of its publication, run again
/// with a refusal of that call, refuses and leaves the marker and the mark with their bytes. Its
/// words say that the mark stays, in place of "Nothing was replaced.". Breaks: drop the call under
/// the prune, and the run again finishes; end a refusal under a mark with "Nothing was replaced.".
#[test]
fn the_setup_is_checked_again_before_a_publication_of_the_same_selection() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    state::publish::stop_after_the_marker();
    let (ran, _) = run(&node, true);
    assert!(ran.is_err());
    let marker = node.roots.state.path.join(state::publish::MARKER);
    let mark = state::backup::unfinished_path(&node.roots.state.path);
    let bytes = |path: &Path| std::fs::read(path).unwrap();
    let (marker_before, mark_before) = (bytes(&marker), bytes(&mark));
    for answer in [Ok(()), Ok(()), Err(())] {
        state::backup::set_setup_for_tests(match answer {
            Ok(()) => Ok(state::backup::Setup::for_tests([false, false])),
            Err(()) => Err(state::backup::Unsupported::Moved {
                root: state::backup::Root::State,
                path: node.roots.state.path.clone(),
            }),
        });
    }
    let (ran, _) = run(&node, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the state root")
            && refused.ends_with(crate::cli::restore::MARK_STAYS)
            && !refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert_eq!(bytes(&marker), marker_before);
    assert_eq!(bytes(&mark), mark_before);
}

/// The call before the mark, in a run again over the mark of a run cut right after it, refuses with
/// the words that the mark stays, and the mark keeps its bytes. Break: end a refusal under a mark
/// with "Nothing was replaced.".
#[test]
fn a_refusal_of_the_setup_before_the_mark_of_a_run_again_says_the_mark_stays() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    crate::cli::restore::RESTORE_STOPS_AT.with(|stop| stop.set(Some("after the mark")));
    let (ran, _) = run(&node, true);
    crate::cli::restore::RESTORE_STOPS_AT.with(|stop| stop.set(None));
    assert_eq!(
        ran.unwrap_err(),
        "a test stopped the restore after the mark"
    );
    let mark = state::backup::unfinished_path(&node.roots.state.path);
    let before = std::fs::read(&mark).unwrap();
    for at in 0..4 {
        state::backup::set_setup_for_tests(match at {
            3 => Err(state::backup::Unsupported::Moved {
                root: state::backup::Root::State,
                path: node.roots.state.path.clone(),
            }),
            _ => Ok(state::backup::Setup::for_tests([false, false])),
        });
    }
    let (ran, _) = run(&node, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the state root")
            && refused.ends_with(crate::cli::restore::MARK_STAYS),
        "{refused}"
    );
    assert_eq!(std::fs::read(&mark).unwrap(), before);
}

/// A refusal at the call under the prune or at the call before the mark, in a first run of an
/// archive that carries the tree of the query log, takes away again the list of the redactions
/// that the run kept, and leaves no mark. Break: keep the list after a refusal before the mark.
#[test]
fn a_refusal_of_the_setup_under_the_prune_or_before_the_mark_leaves_no_kept_list() {
    for call in [2, 3] {
        let (dir, roots) = adopted();
        super::restore_tree::a_tree(&roots);
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
        let node = Node {
            _dir: dir,
            roots,
            archive,
            passphrase: PathBuf::new(),
        };
        for at in 0..=call {
            state::backup::set_setup_for_tests(match at == call {
                true => Err(state::backup::Unsupported::Moved {
                    root: state::backup::Root::State,
                    path: node.roots.state.path.clone(),
                }),
                false => Ok(state::backup::Setup::for_tests([false, false])),
            });
        }
        let (ran, report) = run_with(&node, false, true);
        let refused = ran.unwrap_err();
        assert!(
            refused.ends_with("Nothing was replaced."),
            "call {call}: {refused}"
        );
        assert!(report.contains("redactions"), "call {call}: {report}");
        assert!(!marked(&node), "call {call}");
        assert!(
            !state::backup::kept_list::path(&node.roots.state.path).exists(),
            "call {call}: the kept list stays"
        );
    }
}

/// The call by path comes before the restore makes a root, narrows its mode or makes a lock file:
/// after its refusal, the state root and the config root keep the mode 0755, and no lock file
/// stands. Break: call it after `config::make_roots`, and the modes narrow and the locks stand.
#[test]
fn the_check_by_path_refuses_before_the_roots_and_the_locks_are_made() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    for root in [&roots.state.path, &roots.config.path] {
        std::fs::create_dir_all(root).unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    state::backup::set_setup_for_tests(Err(state::backup::Unsupported::Overlap {
        state: roots.state.path.clone(),
        config: roots.config.path.clone(),
    }));
    let mut report = Vec::new();
    let refused = restore_checking(
        &roots,
        &dir.path().join("backup.tar.gz"),
        None,
        true,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
        ),
        &mut report,
    )
    .unwrap_err();
    assert!(refused.ends_with("Nothing was changed."), "{refused}");
    for root in [&roots.state.path, &roots.config.path] {
        let mode = std::fs::metadata(root).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "{root:?}");
    }
    assert_eq!(std::fs::read_dir(&roots.state.path).unwrap().count(), 0);
}

/// The variable that tells a child of this test binary that it is the child, and names the file
/// that it writes once its test ran.
const CHILD: &str = "TADORU_PKCS12_CHILD_MARK";

/// Run `check` in a child of this test binary, the test `test` alone, in the working directory
/// `cwd`, and in a user and mount namespace of its own where `namespace` says so. Gives false where
/// this user makes no such namespace, and the test skips.
fn in_a_child(test: &str, cwd: &Path, namespace: bool, check: impl FnOnce()) -> bool {
    let unshare: &[&str] = match namespace {
        true => &["-Urm"],
        false => &[],
    };
    in_a_child_with(test, cwd, unshare, check)
}

/// [`in_a_child`], with the child run under `unshare` with the flags `unshare` where they are not
/// empty, such as `-Urmpf` for a process namespace of its own too, in which a procfs mounts.
pub(super) fn in_a_child_with(
    test: &str,
    cwd: &Path,
    unshare: &[&str],
    check: impl FnOnce(),
) -> bool {
    if let Some(mark) = std::env::var_os(CHILD) {
        check();
        std::fs::write(mark, "ran\n").unwrap();
        return true;
    }
    let mut child = match unshare.is_empty() {
        false => {
            let works = std::process::Command::new("unshare")
                .args(unshare)
                .arg("true")
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if !works {
                eprintln!("skipped: this user makes no namespace of its own with {unshare:?}");
                return false;
            }
            let mut child = std::process::Command::new("unshare");
            child.args(unshare).arg(std::env::current_exe().unwrap());
            child
        }
        true => std::process::Command::new(std::env::current_exe().unwrap()),
    };
    let marks = tempfile::tempdir().unwrap();
    let mark = marks.path().join("mark");
    let status = child
        .args(["--exact", test, "--test-threads", "1", "--quiet"])
        .current_dir(cwd)
        .env(CHILD, &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child in {cwd:?} said {status}");
    assert!(mark.exists(), "the child ran no test");
    true
}

/// A real mount below the state root refuses the run at the check by path, before a root is
/// narrowed or a lock file made: the state root holds only what it held, at its mode. It runs as
/// root of a user and mount namespace of its own, and skips where none can be made. Break: call
/// the check by path after `config::make_roots`, and the lock files stand.
#[test]
fn a_real_mount_below_the_state_root_refuses_before_any_change() {
    let test = "cli::tests::restore_pkcs12_paths::a_real_mount_below_the_state_root_refuses_before_any_change";
    in_a_child(test, Path::new("/"), true, || {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let pki = roots.state.path.join("pki");
        std::fs::create_dir_all(&pki).unwrap();
        std::fs::create_dir_all(&roots.config.path).unwrap();
        std::fs::set_permissions(&roots.state.path, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "none"])
            .arg(&pki)
            .status()
            .unwrap();
        assert!(mounted.success());
        let mut report = Vec::new();
        let refused = restore_checking(
            &roots,
            &dir.path().join("backup.tar.gz"),
            None,
            true,
            "0.1.0",
            (
                state::backup::WithoutMac::Refuse,
                state::backup::names::Leave::Refuse,
            ),
            &mut report,
        )
        .unwrap_err();
        assert!(
            refused.contains("is a mount point under the state root")
                && refused.ends_with("Nothing was changed."),
            "{refused}"
        );
        let names: Vec<_> = std::fs::read_dir(&roots.state.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["pki"]);
        let mode = std::fs::metadata(&roots.state.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        let _ = std::process::Command::new("umount").arg(&pki).status();
    });
}

/// Two roots that are not there, below two bind mounts of one directory, would be made as one
/// directory: the check by path refuses them before the restore makes either. It runs as root of a
/// user and mount namespace of its own, and skips where none can be made. Break: pass where neither
/// root stands, and the restore makes the directory before a later call refuses.
#[test]
fn two_missing_roots_below_two_binds_of_one_directory_refuse_before_any_change() {
    let test = "cli::tests::restore_pkcs12_paths::two_missing_roots_below_two_binds_of_one_directory_refuse_before_any_change";
    in_a_child(test, Path::new("/"), true, || {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        for name in ["shared", "a", "b"] {
            std::fs::create_dir(base.join(name)).unwrap();
        }
        for name in ["a", "b"] {
            let mounted = std::process::Command::new("mount")
                .arg("--bind")
                .arg(base.join("shared"))
                .arg(base.join(name))
                .status()
                .unwrap();
            assert!(mounted.success());
        }
        let decided = |path: PathBuf| Decided {
            path,
            source: Source::Flag,
        };
        let roots = Roots {
            state: decided(base.join("a/tadoru")),
            config: decided(base.join("b/tadoru")),
            runtime: decided(base.join("run")),
        };
        let mut report = Vec::new();
        let refused = restore_checking(
            &roots,
            &base.join("backup.tar.gz"),
            None,
            true,
            "0.1.0",
            (
                state::backup::WithoutMac::Refuse,
                state::backup::names::Leave::Refuse,
            ),
            &mut report,
        )
        .unwrap_err();
        assert!(
            refused.contains("overlaps the state root")
                && refused.ends_with("Nothing was changed."),
            "{refused}"
        );
        assert!(!base.join("shared/tadoru").exists());
        for name in ["a", "b"] {
            let _ = std::process::Command::new("umount")
                .arg(base.join(name))
                .status();
        }
    });
}
