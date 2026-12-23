//! The setup check of a restore: the parse of the mount table, the mount of a path by its ID, the
//! refusals of a mount below a root, of overlapping roots and of a volume that folds case, the
//! probes and what they leave, and the seam of the tests.

use std::os::fd::BorrowedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;
use crate::backup::{PinnedRoot, set_setup_for_tests};

/// Two roots side by side in a fresh folder: `state` with `secrets/node` and `pki`, and `config`.
fn two_roots() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let state = base.join("state");
    let config = base.join("config");
    std::fs::create_dir_all(state.join("secrets/node")).unwrap();
    std::fs::create_dir_all(state.join("pki")).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    (dir, state, config)
}

fn checked(state: &Path, config: &Path) -> Result<Setup, Unsupported> {
    supported_setup(&PinnedRoot::open(state).unwrap(), config)
}

/// The check by path of two roots, for a restore whose archive lies outside both.
fn by_path(state: &Path, config: &Path) -> Result<Vec<PathBuf>, Unsupported> {
    let outside = tempfile::NamedTempFile::new().unwrap();
    let inputs = Inputs::opened(outside.path(), None).unwrap();
    supported_setup_at(state, config, &inputs).map_err(|refused| match refused {
        StartRefused::Setup(unsupported) => unsupported,
        other => panic!("{other}"),
    })
}

/// The setup of a check of two roots of the tests, which tell case and the Unicode forms apart on
/// Linux. Off Linux the check refuses every root, since it cannot read the access control list of
/// an open root there, and this gives none.
fn passed(result: Result<Setup, Unsupported>) -> Option<Setup> {
    match result {
        Ok(setup) if cfg!(target_os = "linux") => {
            assert!(!setup.folds_normal_forms(Root::State));
            assert!(!setup.folds_normal_forms(Root::Config));
            Some(setup)
        }
        Err(Unsupported::NotSupportedHere { .. }) if cfg!(not(target_os = "linux")) => None,
        result => panic!("{result:?}"),
    }
}

/// Off Linux the check refuses an owned root of mode 0700, with the reason of a system where it
/// cannot read the access control list of the open root, and makes no probe. It runs on macOS, by
/// hand. Break: let the check go on to the probes off Linux.
#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_the_check_refuses_with_its_reason() {
    let (_dir, state, config) = two_roots();
    for root in [&state, &config] {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let before = (top_of(&state), top_of(&config));
    let refused = checked(&state, &config).unwrap_err();
    assert!(
        matches!(
            refused,
            Unsupported::NotSupportedHere {
                root: Root::State,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!((top_of(&state), top_of(&config)), before);
}

/// A look at a name with no link followed, as the probes make it.
fn real(directory: BorrowedFd<'_>, name: &str) -> rustix::io::Result<Identity> {
    rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map(|found| identity(&found))
}

/// The name of the case probe in upper case, as the probe looks it up.
const UPPER_PREFIX: &str = ".TADORU-PROBE-";

/// A lookup that tells case and the forms apart on every volume.
fn apart(directory: BorrowedFd<'_>, name: &str) -> rustix::io::Result<Identity> {
    match name.starts_with(UPPER_PREFIX) || name.contains('\u{301}') {
        true => Err(rustix::io::Errno::NOENT),
        false => real(directory, name),
    }
}

/// The names, the bytes and the modes at the top of `root`.
fn top_of(root: &Path) -> Vec<(String, Option<Vec<u8>>, u32)> {
    let mut found: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
            let bytes = metadata
                .is_file()
                .then(|| std::fs::read(entry.path()).unwrap());
            let name = entry.file_name().into_string().unwrap();
            (name, bytes, metadata.permissions().mode())
        })
        .collect();
    found.sort();
    found
}

/// A config root equal to the state root, below it, and above it each refuse, and two roots side
/// by side pass, through the real check. Break: test one direction alone, `state.starts_with
/// (config)`, in `overlapping_paths`, in `Places::overlap` and in the walk of `holds` from the
/// state root, and the config root below the state root passes.
#[cfg(target_os = "linux")]
#[test]
fn roots_that_overlap_by_path_refuse() {
    let (_dir, state, config) = two_roots();
    passed(checked(&state, &config));
    for config in [
        state.clone(),
        state.join("pki"),
        state.parent().unwrap().to_path_buf(),
    ] {
        let refused = checked(&state, &config).unwrap_err();
        assert!(
            matches!(refused, Unsupported::Overlap { .. }),
            "{config:?}: {refused}"
        );
    }
}

/// The probe of the case with a lookup that the test gives. A lookup that finds the probe under
/// its name in upper case is a volume that folds case, and no probe file stays after the refusal.
/// A lookup that finds nothing passes. The probe of the normal forms gives the fact where the
/// other form finds the probe, or where the volume refuses the name. The lookups answer for the
/// names that the volume of the test could fold, so the test holds on every volume. Break: take
/// EILSEQ as a volume that tells the forms apart, and the last case gives false.
#[test]
fn the_probes_tell_a_fold_of_case_and_of_normal_forms() {
    let (_dir, state, _) = two_roots();
    let handle = PinnedRoot::open(&state).unwrap();
    let directory = handle.descriptor();
    let before = top_of(&state);
    let folds_case =
        |directory: BorrowedFd<'_>, name: &str| real(directory, &name.to_ascii_lowercase());
    let refused = probed(directory, Root::State, &state, &folds_case).unwrap_err();
    assert!(
        matches!(
            refused,
            Unsupported::FoldsCase {
                root: Root::State,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!(top_of(&state), before, "a probe stayed after the refusal");

    assert!(!probed(directory, Root::State, &state, &apart).unwrap());
    let folds_forms = |directory: BorrowedFd<'_>, name: &str| match name.starts_with(UPPER_PREFIX) {
        true => Err(rustix::io::Errno::NOENT),
        false => real(directory, &name.replace("e\u{301}", "\u{e9}")),
    };
    assert!(probed(directory, Root::State, &state, &folds_forms).unwrap());
    let refuses_forms = |directory: BorrowedFd<'_>, name: &str| match (
        name.starts_with(UPPER_PREFIX),
        name.contains('\u{301}'),
    ) {
        (true, _) => Err(rustix::io::Errno::NOENT),
        (_, true) => Err(rustix::io::Errno::ILSEQ),
        _ => real(directory, name),
    };
    assert!(probed(directory, Root::State, &state, &refuses_forms).unwrap());
    assert_eq!(top_of(&state), before);
}

/// No removal of a probe takes another file. A directory of the operator, with a file in it, put
/// in place of the private directory of a probe, stays with its file, and so does a file of the
/// operator put in the private directory: the private directory goes only where it is empty, and
/// the call refuses with its name. Break: remove the private directory with all that it holds, and
/// the file of the operator goes.
#[test]
fn a_file_of_the_operator_at_a_probe_stays() {
    let (_dir, state, _) = two_roots();
    let handle = PinnedRoot::open(&state).unwrap();
    let directory = handle.descriptor();
    let the_probe = || {
        std::fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.to_string_lossy().contains(PROBE_PREFIX))
            .unwrap()
    };
    for in_place in [true, false] {
        let planted_at = std::cell::RefCell::new(None);
        let plant = |directory: BorrowedFd<'_>, name: &str| match (
            name.starts_with(UPPER_PREFIX),
            name == FORMS.1,
            in_place,
        ) {
            (true, _, true) => {
                let probe = the_probe();
                let theirs = state.join("theirs");
                std::fs::create_dir(&theirs).unwrap();
                std::fs::write(theirs.join("theirs.p12"), "a bundle of the operator").unwrap();
                std::fs::remove_dir(&probe).unwrap();
                std::fs::rename(&theirs, &probe).unwrap();
                *planted_at.borrow_mut() = Some(probe.join("theirs.p12"));
                Err(rustix::io::Errno::NOENT)
            }
            (_, true, false) => {
                let probe = the_probe();
                std::fs::write(probe.join("theirs.p12"), "a bundle of the operator").unwrap();
                *planted_at.borrow_mut() = Some(probe.join("theirs.p12"));
                Err(rustix::io::Errno::NOENT)
            }
            _ => apart(directory, name),
        };
        let refused = probed(directory, Root::State, &state, &plant).unwrap_err();
        let planted = planted_at.borrow_mut().take().expect("the lookup planted");
        assert_eq!(
            std::fs::read(&planted).unwrap(),
            b"a bundle of the operator",
            "in place = {in_place}"
        );
        let probe = planted.parent().unwrap().to_path_buf();
        assert!(
            refused.to_string().contains(&probe.display().to_string()),
            "{refused}"
        );
        std::fs::remove_dir_all(&probe).unwrap();
    }
}

/// Each removal of a probe is tried, and each that fails is named in the refusal: here the file
/// of the forms in its private directory, and the directory in the root, both under a mode of
/// 0500. It runs as a user other than root, whom the mode keeps from removing a name. Break: stop
/// at the first removal that fails, and the private directory is not named.
#[test]
fn every_probe_that_does_not_go_is_named() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, state, _) = two_roots();
    let handle = PinnedRoot::open(&state).unwrap();
    let locked = |directory: BorrowedFd<'_>, name: &str| {
        if name == FORMS.1 {
            for entry in std::fs::read_dir(&state).unwrap() {
                let path = entry.unwrap().path();
                if path.to_string_lossy().contains(PROBE_PREFIX) {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500))
                        .unwrap();
                }
            }
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        apart(directory, name)
    };
    let refused = probed(handle.descriptor(), Root::State, &state, &locked).unwrap_err();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let left: Vec<PathBuf> = std::fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains(PROBE_PREFIX))
        .collect();
    let [left] = left.as_slice() else {
        panic!("{left:?}");
    };
    let words = refused.to_string();
    assert!(
        matches!(&refused, Unsupported::ProbeStays(left) if left.len() == 2)
            && words.starts_with("the check could not remove its probe, which stays: /")
            && words.contains(&format!("{} (", left.join(FORMS.0).display()))
            && words.contains(&format!("{} (", left.display())),
        "{words}"
    );
    std::fs::set_permissions(left, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(left).unwrap();
}

/// A root that moves while the probes run is caught before the check passes: the config root
/// renamed away during the probe of the state root refuses as a config root that moved. Break:
/// skip the hold again of each root before the check passes.
#[cfg(target_os = "linux")]
#[test]
fn a_root_that_moves_during_the_probes_refuses() {
    let (_dir, state, config) = two_roots();
    let pinned = PinnedRoot::open(&state).unwrap();
    let away = config.with_file_name("away");
    let moving = |directory: BorrowedFd<'_>, name: &str| {
        if name.starts_with(UPPER_PREFIX) && config.exists() {
            std::fs::rename(&config, &away).unwrap();
        }
        apart(directory, name)
    };
    let refused = super::checked(&pinned, &config, &moving).unwrap_err();
    assert!(
        matches!(&refused, Unsupported::Moved { root: Root::Config, path } if *path == config),
        "{refused}"
    );
}

/// The path of a root is the one that the kernel gives its open handle. After a rename of the
/// folder above it, the kernel names the new place, and a path that names another directory is
/// refused. A case-folding parent, which gives a root a second spelling, needs a volume that this
/// machine cannot make: that case is a manual test. Break: give back the path as the call spelled
/// it, and the old place comes back.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[test]
fn a_root_is_named_by_the_path_of_its_open_handle() {
    let (dir, state, _) = two_roots();
    let handle = PinnedRoot::open(&state).unwrap();
    let identity = identity_of(handle.descriptor()).unwrap();
    let moved = dir.path().join("moved");
    std::fs::create_dir(&moved).unwrap();
    let moved = std::fs::canonicalize(&moved).unwrap().join("state");
    std::fs::rename(&state, &moved).unwrap();
    assert_eq!(kernel_path(handle.descriptor(), identity).unwrap(), moved);
    let above = PinnedRoot::open(moved.parent().unwrap()).unwrap();
    let other = identity_of(above.descriptor()).unwrap();
    assert!(kernel_path(handle.descriptor(), other).is_err());
}

/// A call removes the probe files that it made and no other file: the names, the bytes and the
/// modes at the top of each root are as before. A file of the operator whose name has the prefix
/// of a probe stays. Break: remove every file of the prefix before the probe, and the file of the
/// operator goes. Skip the removal of a probe, and a name stays.
#[test]
fn a_call_leaves_each_root_as_it_found_it() {
    let (_dir, state, config) = two_roots();
    for root in [&state, &config] {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let theirs = format!("{PROBE_PREFIX}0000000000000000");
    std::fs::write(state.join(&theirs), "a bundle of the operator").unwrap();
    std::fs::write(config.join(&theirs), "another").unwrap();
    std::fs::write(config.join("server.toml"), "max_retries = 4\n").unwrap();
    let before = (top_of(&state), top_of(&config));
    passed(checked(&state, &config));
    assert_eq!((top_of(&state), top_of(&config)), before);
}

/// A root that another user can change refuses before any probe, and the root stays as it was: a
/// root that its group or others can write, and a root that another user owns, here a folder of
/// root's, `/usr`, as the config root. The owner test does not run as root, which owns `/usr`.
/// Breaks: skip the test of the mode, and the root of mode 0770 passes; skip the test of the
/// owner, and `/usr` reaches the probes and refuses for another reason.
#[test]
fn a_root_that_another_user_can_change_refuses() {
    let (_dir, state, config) = two_roots();
    for (root, which, mode) in [(&state, Root::State, 0o770), (&config, Root::Config, 0o757)] {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode)).unwrap();
        let before = top_of(root);
        let refused = checked(&state, &config).unwrap_err();
        assert!(
            matches!(&refused, Unsupported::Shared { root, why: Shared::Mode(found), .. }
                if *root == which && *found == mode),
            "{refused}"
        );
        assert_eq!(top_of(root), before);
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    if rustix::process::geteuid().is_root() {
        return;
    }
    let refused = checked(&state, Path::new("/usr")).unwrap_err();
    assert!(
        matches!(
            &refused,
            Unsupported::Shared {
                root: Root::Config,
                why: Shared::Owner { owner: 0, .. },
                ..
            }
        ),
        "{refused}"
    );
}

/// The state root renamed away after its pin, and another directory put at its path, are each a
/// root that moved. Break: skip `still_at_its_path` and the identity of the real path, and the
/// first gives `Unreadable` and the second passes.
#[test]
fn a_state_root_that_moved_after_its_pin_refuses() {
    let (_dir, state, config) = two_roots();
    let pinned = PinnedRoot::open(&state).unwrap();
    let away = state.with_file_name("away");
    std::fs::rename(&state, &away).unwrap();
    let refused = supported_setup(&pinned, &config).unwrap_err();
    assert!(matches!(refused, Unsupported::Moved { .. }), "{refused}");
    std::fs::create_dir(&state).unwrap();
    let refused = supported_setup(&pinned, &config).unwrap_err();
    assert!(matches!(refused, Unsupported::Moved { .. }), "{refused}");
}

/// The answers of the seam go one to each call, in order, and a call with an answer reads nothing,
/// so a config root that is not there does not refuse it. A call past the answers reads. Break:
/// keep one answer alone, and the second call reads and refuses the missing root.
#[test]
fn the_seam_gives_one_answer_to_each_call_in_order() {
    let (_dir, state, _) = two_roots();
    let missing = state.with_file_name("missing");
    set_setup_for_tests(Ok(Setup::for_tests([true, false])));
    set_setup_for_tests(Err(Unsupported::Moved {
        root: Root::State,
        path: state.clone(),
    }));
    let first = checked(&state, &missing).unwrap();
    assert!(first.folds_normal_forms(Root::State) && !first.folds_normal_forms(Root::Config));
    assert_eq!(first.inside_a_root(Path::new("/")).unwrap(), None);
    assert!(matches!(
        checked(&state, &missing),
        Err(Unsupported::Moved { .. })
    ));
    assert!(matches!(
        checked(&state, &missing),
        Err(Unsupported::Unreadable {
            what: "the config root",
            ..
        })
    ));
}

/// The words of each refusal give the reason, with each path escaped, and then the sentence of the
/// supported setup. Break: drop the sentence after the reason.
#[test]
fn each_refusal_names_the_supported_setup() {
    let odd = PathBuf::from("/srv/a\nb");
    let refusals = [
        Unsupported::Moved {
            root: Root::Config,
            path: odd.clone(),
        },
        Unsupported::MountUnder {
            root: Root::Config,
            path: odd.clone(),
            mount_point: odd.join("m"),
        },
        Unsupported::Overlap {
            state: odd.clone(),
            config: odd.join("c"),
        },
        Unsupported::FoldsCase {
            root: Root::State,
            path: odd.clone(),
        },
        Unsupported::Shared {
            root: Root::Config,
            path: odd.clone(),
            why: Shared::Mode(0o775),
        },
        Unsupported::Shared {
            root: Root::State,
            path: odd.clone(),
            why: Shared::NoOwners,
        },
        Unsupported::NotSupportedHere {
            root: Root::State,
            path: odd.clone(),
        },
        Unsupported::Unreadable {
            what: "the mount table /proc/self/mountinfo",
            source: std::io::Error::other("cut short"),
        },
    ];
    for refusal in refusals {
        let words = refusal.to_string();
        assert!(
            words.ends_with(
                "A restore supports this setup: two roots that the user of the restore owns and \
                 others cannot write, no mount point below the state root or the config root, two \
                 roots that do not overlap, and volumes that tell case apart."
            ),
            "{words}"
        );
        assert!(!words.contains('\n'), "{words}");
    }
}

/// The words of a refusal of the mount table escape a line end of a mount point, as `\012`
/// gives it. Break: write the source of `Unreadable` as it is, and the words hold a line end.
#[cfg(target_os = "linux")]
#[test]
fn the_words_of_a_table_escape_its_mount_points() {
    let table = "1 0 8:1 / / rw - ext4 a rw\n3 1 8:2 / /x\\012z rw - ext4 b rw\n";
    let refused = Setup::for_tests_with_mounts(
        [false; 2],
        table,
        [(Path::new("/q/state"), 3), (Path::new("/c"), 1)],
        &[],
    )
    .unwrap_err();
    let words = refused.to_string();
    assert!(
        matches!(refused, Unsupported::Unreadable { .. }) && words.contains("/x\\nz"),
        "{words}"
    );
    assert!(!words.contains('\n'), "{words}");
}

/// The check by path judges a root that is not there by where the restore would make it: two
/// missing roots side by side pass, a missing config root below a state root that stands refuses,
/// and so does one below a missing state root, by path. Two roots that stand pass, and the call
/// leaves each as it was. Break: judge only the roots that stand, and the missing config root below
/// the state root passes.
#[cfg(target_os = "linux")]
#[test]
fn the_check_by_path_judges_a_missing_root_by_where_it_would_be_made() {
    let (dir, state, config) = two_roots();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let before = (top_of(&state), top_of(&config));
    by_path(&state, &config).unwrap();
    assert_eq!((top_of(&state), top_of(&config)), before);
    by_path(&base.join("new/state"), &base.join("new/config")).unwrap();
    for (state, config) in [
        (state.clone(), state.join("pki/new/config")),
        (base.join("new/state"), base.join("new/state/config")),
    ] {
        let refused = by_path(&state, &config).unwrap_err();
        assert!(
            matches!(refused, Unsupported::Overlap { .. }),
            "{config:?}: {refused}"
        );
    }
}

/// Off Linux the check by path refuses at once, with the path of the state root and with no answer
/// of the seam, also where neither root stands, and it makes neither root. Break: refuse only for
/// a root that stands, and the two missing roots pass.
#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_the_check_by_path_refuses_before_it_reads_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let (state, config) = (base.join("new/state"), base.join("new/config"));
    let refused = by_path(&state, &config).unwrap_err();
    assert!(
        matches!(&refused, Unsupported::NotSupportedHere { root: Root::State, path } if *path == state),
        "{refused}"
    );
    assert!(!base.join("new").exists());
}

/// The answer of the setup check for two roots that the operator names, for a manual test on a
/// machine that can make what this one cannot, such as a parent directory that folds case:
/// `TADORU_SETUP_STATE` and `TADORU_SETUP_CONFIG` name the roots, and `TADORU_SETUP_EXPECT` the
/// answer, `pass`, `mount-under`, `overlap`, `folds-case`, `no-owners` or `not-supported`. It runs
/// only when asked by name.
#[test]
#[ignore = "a manual test: it needs the roots of the environment"]
fn the_setup_that_the_environment_names_gives_its_answer() {
    let named = |name: &str| std::env::var_os(name).map(PathBuf::from).expect(name);
    let (state, config) = (named("TADORU_SETUP_STATE"), named("TADORU_SETUP_CONFIG"));
    let found = checked(&state, &config);
    let expected = std::env::var("TADORU_SETUP_EXPECT").expect("TADORU_SETUP_EXPECT");
    let matched = matches!(
        (expected.as_str(), &found),
        ("pass", Ok(_))
            | ("mount-under", Err(Unsupported::MountUnder { .. }))
            | ("overlap", Err(Unsupported::Overlap { .. }))
            | ("folds-case", Err(Unsupported::FoldsCase { .. }))
            | (
                "no-owners",
                Err(Unsupported::Shared {
                    why: Shared::NoOwners,
                    ..
                })
            )
            | ("not-supported", Err(Unsupported::NotSupportedHere { .. }))
    );
    assert!(matched, "{expected}: {found:?}");
}

/// The tests of real mounts run in a child of this test binary, as root of a user and mount
/// namespace of its own, where it may mount. They skip where this user makes no such namespace.
#[cfg(target_os = "linux")]
mod namespaces {
    use std::path::Path;

    use super::*;
    use crate::backup::mounts::tests::namespaces::{in_a_namespace, mounted, unmounted};

    /// Real mounts. A tmpfs and a bind of the same device below the state root each refuse, and a
    /// tmpfs at a sibling whose name starts with that of the state root passes. A bind of
    /// `STATE/secrets/node` used as the config root refuses, and so does the same bind over a
    /// tmpfs at the config root, which it covers. A bind of `STATE/pki` at a point outside the
    /// roots passes, and that point lies inside the state root. Break: compare a mount point with a
    /// root by bytes, not by parts, and the sibling refuses. Take the mount of a path by the
    /// longest prefix of its point, and the covered tmpfs passes. Skip the compare of the mount ID
    /// of the path of the state root with that of its pin, and the bind over the root passes.
    #[test]
    fn real_mounts_below_and_across_the_roots() {
        in_a_namespace(
            "backup::setup::tests::namespaces::real_mounts_below_and_across_the_roots",
            || {
                let (_dir, state, config) = two_roots();
                let base = state.parent().unwrap().to_path_buf();
                let other = base.join("other");
                std::fs::create_dir_all(&other).unwrap();
                checked(&state, &config).unwrap();

                for (arguments, source, target) in [
                    (&["-t", "tmpfs"][..], Path::new("none"), state.join("pki/m")),
                    (&["--bind"][..], other.as_path(), state.join("pki/b")),
                ] {
                    mounted(arguments, source, &target);
                    let refused = checked(&state, &config).unwrap_err();
                    assert!(
                        matches!(&refused, Unsupported::MountUnder { root: Root::State, mount_point, .. }
                            if *mount_point == target),
                        "{refused}"
                    );
                    unmounted(&target);
                }
                let sibling = base.join("state-x");
                mounted(&["-t", "tmpfs"], Path::new("none"), &sibling);
                checked(&state, &config).unwrap();
                unmounted(&sibling);

                let bound = base.join("z/cfg");
                mounted(&["--bind"], &state.join("secrets/node"), &bound);
                let refused = checked(&state, &bound).unwrap_err();
                assert!(matches!(refused, Unsupported::Overlap { .. }), "{refused}");
                unmounted(&bound);

                let covered = base.join("w/cfg");
                std::fs::create_dir_all(state.join("secrets/node/inner")).unwrap();
                mounted(&["-t", "tmpfs"], Path::new("none"), &covered.join("inner"));
                mounted(&["--bind"], &state.join("secrets/node"), &covered);
                let refused = checked(&state, &covered.join("inner")).unwrap_err();
                assert!(matches!(refused, Unsupported::Overlap { .. }), "{refused}");
                unmounted(&covered);
                unmounted(&covered.join("inner"));

                // A bind of the state root over its own path, after the pin, is another root.
                let pinned = PinnedRoot::open(&state).unwrap();
                mounted(&["--bind"], &state, &state);
                let refused = supported_setup(&pinned, &config).unwrap_err();
                assert!(matches!(refused, Unsupported::Moved { .. }), "{refused}");
                unmounted(&state);
                supported_setup(&pinned, &config).unwrap();

                let certs = base.join("z/certs");
                mounted(&["--bind"], &state.join("pki"), &certs);
                let setup = checked(&state, &config).unwrap();
                assert_eq!(setup.inside_a_root(&certs).unwrap(), Some(Root::State));
                assert_eq!(setup.inside_a_root(&other).unwrap(), None);
                assert_eq!(
                    setup.inside_a_root(&state.join("pki")).unwrap(),
                    Some(Root::State)
                );
                assert_eq!(setup.inside_a_root(&config).unwrap(), Some(Root::Config));
                unmounted(&certs);
            },
        );
    }
}
