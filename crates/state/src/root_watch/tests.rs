//! Tests of the watch of a state root: which moves it finds, what it does where a watch cannot be
//! made, and how it begins while the path changes.

use std::os::unix::fs::{PermissionsExt as _, symlink};

use super::*;

/// A folder with the state root `a/b/state` and the other directory `other`.
fn two() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().canonicalize().unwrap();
    let root = real.join("a/b/state");
    let other = real.join("other");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir(&other).unwrap();
    (dir, root, other)
}

/// Move `path` away, put `other` at it, and put both back.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn swapped(path: &Path, other: &Path) {
    let aside = path.with_extension("aside");
    std::fs::rename(path, &aside).unwrap();
    std::fs::rename(other, path).unwrap();
    std::fs::rename(path, other).unwrap();
    std::fs::rename(&aside, path).unwrap();
}

/// A set hook, cleared at the end of the test, also where it fails.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct Set(&'static std::thread::LocalKey<std::cell::RefCell<hooks::Run>>);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Set {
    fn new(
        hook: &'static std::thread::LocalKey<std::cell::RefCell<hooks::Run>>,
        run: impl FnMut() + 'static,
    ) -> Self {
        hook.with(|slot| *slot.borrow_mut() = Some(Box::new(run)));
        Self(hook)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for Set {
    fn drop(&mut self) {
        self.0.with(|slot| *slot.borrow_mut() = None);
    }
}

/// A move of the state root away and back is found with everything at its place again, and stays
/// found. So is a move of a directory above it, which the words name.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_move_away_and_back_is_found() {
    for above in [0, 1, 2] {
        let (_dir, root, other) = two();
        let watch = RootWatch::begin(&root).unwrap();
        assert_eq!(watch.unwatched(), None);
        assert_eq!(watch.look(), Ok(()));
        let moved = root.ancestors().nth(above).unwrap().to_path_buf();
        swapped(&moved, &other);

        let found = watch.look().unwrap_err();
        assert_eq!(
            found,
            Moved::Event {
                root: root.clone(),
                directory: moved.clone(),
            }
        );
        assert_eq!(watch.look(), Err(found.clone()), "the next look forgot it");
        let words = found.to_string();
        let named = match above {
            0 => format!("the state root {} was moved while this ran", root.display()),
            _ => format!(
                "{}, a directory above the state root {}, was moved while this ran",
                moved.display(),
                root.display()
            ),
        };
        assert!(words.starts_with(&named), "{words}");
    }
}

/// An exchange of two directories in one call and an exchange back are found too.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn an_exchange_and_its_return_are_found() {
    let (_dir, root, other) = two();
    let watch = RootWatch::begin(&root).unwrap();
    for _ in 0..2 {
        exchanged(&root, &other);
    }
    assert!(matches!(watch.look(), Err(Moved::Event { .. })));
}

/// Exchange the two directories in one call.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn exchanged(one: &Path, two: &Path) {
    rustix::fs::renameat_with(CWD, one, CWD, two, rustix::fs::RenameFlags::EXCHANGE).unwrap();
}

/// The work of a command and of a server inside the state root, and beside the directories above
/// it, is no move. Each look answers at once with no event there.
#[test]
fn work_inside_the_state_root_is_no_move() {
    let (_dir, root, other) = two();
    let watch = RootWatch::begin(&root).unwrap();
    std::fs::write(root.join("one"), "a").unwrap();
    std::fs::rename(root.join("one"), root.join("two")).unwrap();
    std::fs::remove_file(root.join("two")).unwrap();
    std::fs::create_dir(root.join("folder")).unwrap();
    std::fs::rename(root.join("folder"), root.join("moved")).unwrap();
    std::fs::remove_dir(root.join("moved")).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&other, root.parent().unwrap().join("beside")).unwrap();
    for _ in 0..3 {
        assert_eq!(watch.look(), Ok(()));
    }
}

/// With no queue of events, the watch says why and the looks at the path still find a state root
/// that is not at its path. A move away and back is then not seen, which the test holds so that
/// the first half shows what the path alone finds.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn with_no_queue_the_look_at_the_path_remains() {
    let (_dir, root, other) = two();
    hooks::NO_QUEUE.with(|error| error.set(Some(Errno::MFILE)));
    let watch = RootWatch::begin(&root);
    hooks::NO_QUEUE.with(|error| error.set(None));
    let watch = watch.unwrap();
    let Some(Unwatched::All(why)) = watch.unwatched() else {
        panic!("{:?}", watch.unwatched());
    };
    assert!(why.contains("Too many open files"), "{why}");

    swapped(&root, &other);
    assert_eq!(watch.look(), Ok(()));

    std::fs::rename(&root, root.with_extension("aside")).unwrap();
    std::fs::rename(&other, &root).unwrap();
    assert_eq!(
        watch.look(),
        Err(Moved::Elsewhere {
            root: root.clone(),
            directory: root.clone(),
        })
    );
    // Back at its path, the state root is no proof of what the run did in between.
    std::fs::rename(&root, &other).unwrap();
    std::fs::rename(root.with_extension("aside"), &root).unwrap();
    assert!(watch.look().is_err());
}

/// A queue that is not made for another reason than a limit, a right or a missing call begins no
/// watch, so no run goes on unwatched after a failure that nobody expects. Break: go on after every
/// error.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_queue_that_fails_for_another_reason_begins_no_watch() {
    let (_dir, root, _) = two();
    hooks::NO_QUEUE.with(|error| error.set(Some(Errno::IO)));
    let begun = RootWatch::begin(&root);
    hooks::NO_QUEUE.with(|error| error.set(None));
    let refused = begun.unwrap_err();
    assert!(matches!(refused, BeginError::Failed { .. }), "{refused}");
    let words = refused.to_string();
    assert!(
        words.contains(&root.display().to_string()) && words.contains("Input/output error"),
        "{words}"
    );
}

/// A directory above the state root that lets this user pass no more hides whether the path still
/// leads to the state root, and nothing moved. The look refuses with the path and the reason, and
/// says no move. One that this user can still pass, and no longer read, changes nothing. As root
/// every directory opens, so the test proves nothing there and says so. Break: take every error of
/// the look at a path for a move.
#[test]
fn a_directory_that_closes_is_no_move() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root passes every directory");
        return;
    }
    let (_dir, root, _) = two();
    let above = root.parent().unwrap().parent().unwrap().to_path_buf();
    let mode = |mode| {
        std::fs::set_permissions(&above, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let watch = RootWatch::begin(&root).unwrap();
    mode(0o311);
    assert_eq!(watch.look(), Ok(()));
    mode(0o000);
    let found = watch.look();
    mode(0o700);
    let found = found.unwrap_err();
    assert!(matches!(found, Moved::Lost { .. }), "{found}");
    let words = found.to_string();
    assert!(
        words.contains(&format!("{}/b: Permission denied", above.display())),
        "{words}"
    );
    assert!(!words.contains("is no longer the directory"), "{words}");
}

/// A directory above the state root that this user can pass and not read has no watch: the watch
/// names it, and the others still tell of a move. As root every directory reads, so the test
/// proves nothing there and says so.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_directory_that_does_not_read_is_named_and_the_others_are_watched() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root reads every directory");
        return;
    }
    let (_dir, root, other) = two();
    let closed = root.parent().unwrap().parent().unwrap().to_path_buf();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o311)).unwrap();
    let watch = RootWatch::begin(&root).unwrap();
    assert_eq!(
        watch.unwatched(),
        Some(&Unwatched::Part(format!(
            "{}: Permission denied (os error 13)",
            closed.display()
        )))
    );
    assert_eq!(watch.look(), Ok(()));
    swapped(&root, &other);
    assert!(matches!(watch.look(), Err(Moved::Event { .. })));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A link above the state root is followed once: the path of the watch is the real one, and a later
/// change of the link is no move. A path from the current directory gives the same real path.
#[test]
fn the_path_is_the_real_one_and_a_link_above_is_followed_once() {
    let (dir, root, other) = two();
    let link = dir.path().join("current");
    symlink(root.parent().unwrap(), &link).unwrap();
    let watch = RootWatch::begin(&link.join("state")).unwrap();
    assert_eq!(watch.path(), root);
    std::fs::remove_file(&link).unwrap();
    symlink(&other, &link).unwrap();
    assert_eq!(watch.look(), Ok(()));

    let here = std::env::current_dir().unwrap().canonicalize().unwrap();
    let mut relative = PathBuf::new();
    for _ in here.components().skip(1) {
        relative.push("..");
    }
    relative.push(root.strip_prefix("/").unwrap());
    assert!(relative.is_relative());
    assert_eq!(RootWatch::begin(&relative).unwrap().path(), root);
}

/// A state root that is a link, a file or nothing begins no watch. A slash or a `/.` at the end of
/// the path does not hide the link, which the system then follows. The same ends on the directory
/// itself begin a watch. Break: open the path as it was given.
#[test]
fn a_path_that_is_no_directory_is_refused() {
    let (dir, root, _) = two();
    let link = dir.path().join("link");
    symlink(&root, &link).unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let ended = |path: &Path, end: &str| {
        let mut path = path.as_os_str().to_owned();
        path.push(end);
        PathBuf::from(path)
    };
    for end in ["/", "/.", "//./"] {
        assert_eq!(RootWatch::begin(&ended(&root, end)).unwrap().path(), root);
    }
    let links = ["/", "/.", "//./"].map(|end| ended(&link, end));
    for path in [link, file, dir.path().join("none")]
        .into_iter()
        .chain(links)
    {
        let refused = RootWatch::begin(&path).unwrap_err();
        assert!(matches!(refused, BeginError::Unsteady { .. }), "{refused}");
        let words = refused.to_string();
        assert!(words.starts_with(&path.display().to_string()), "{words}");
    }
}

/// A change of the path while the watch begins starts it again once. A second change refuses, and
/// never leaves a run with a watch on another directory than the one at the path. The change comes
/// after the path is resolved, and after the watches are made, where the state root is back before
/// the first look.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_change_of_the_path_while_the_watch_begins_starts_it_again_once() {
    for (hook, exchanges) in [(&hooks::RESOLVED, 1), (&hooks::ADDED, 2)] {
        for changes in [1, 2] {
            let (_dir, root, other) = two();
            let tries = std::rc::Rc::new(std::cell::Cell::new(0));
            let _set = Set::new(hook, {
                let (root, tries) = (root.clone(), std::rc::Rc::clone(&tries));
                let other = other.clone();
                move || {
                    tries.set(tries.get() + 1);
                    if tries.get() <= changes {
                        for _ in 0..exchanges {
                            exchanged(&root, &other);
                        }
                    }
                }
            });
            let begun = RootWatch::begin(&root);
            assert_eq!(tries.get(), 2, "{exchanges} {changes}");
            match changes {
                1 => {
                    let watch = begun.unwrap();
                    assert_eq!(watch.look(), Ok(()));
                    swapped(&root, &other);
                    assert!(watch.look().is_err());
                }
                _ => assert!(matches!(begun, Err(BeginError::Unsteady { .. }))),
            }
        }
    }
}

/// A queue that overflowed, an event that names no known watch, and the end of a known watch alone
/// tell nothing of where the state root was, and the words say that and claim no move. A move, a
/// deletion and an unmount are a move of the directory, also with the end of its watch. Break: take
/// each event of a known watch for a move.
#[cfg(target_os = "linux")]
#[test]
fn a_lost_event_is_no_clean_look() {
    use rustix::fs::inotify::ReadFlags;
    let (_dir, root, _) = two();
    let watch = RootWatch::begin(&root).unwrap();
    let (known, place) = *watch.events.watches.last().unwrap();
    for flags in [
        ReadFlags::MOVE_SELF,
        ReadFlags::DELETE_SELF,
        ReadFlags::UNMOUNT,
        ReadFlags::DELETE_SELF | ReadFlags::IGNORED,
    ] {
        assert_eq!(
            watch.events.of(known, flags),
            events::Told::Moved(place),
            "{flags:?}"
        );
    }
    for (id, flags, said) in [
        (known, ReadFlags::IGNORED, "its watch of a directory ended"),
        (
            -1,
            ReadFlags::QUEUE_OVERFLOW,
            "its queue of events was full",
        ),
        (i32::MAX, ReadFlags::MOVE_SELF, "does not know"),
    ] {
        let events::Told::Lost(why) = watch.events.of(id, flags) else {
            panic!("{flags:?} is no lost event");
        };
        let words = Moved::Lost {
            root: root.clone(),
            why,
        }
        .to_string();
        assert!(words.contains("cannot tell whether"), "{words}");
        assert!(words.contains(said), "{words}");
        assert!(!words.contains("was moved"), "{words}");
    }
}

/// After the begin, the run holds one descriptor of the state root and the queue, and none of a
/// directory above it. A program that the process starts gets neither.
#[cfg(target_os = "linux")]
#[test]
fn the_watch_keeps_no_directory_above_open_and_gives_nothing_to_a_child() {
    let (_dir, root, _) = two();
    let _watch = RootWatch::begin(&root).unwrap();
    let held = |path: &Path| {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
            .filter(|target| target == path)
            .count()
    };
    assert_eq!(held(&root), 1);
    assert_eq!(held(root.parent().unwrap()), 0);

    let child = std::process::Command::new("/bin/ls")
        .args(["-l", "/proc/self/fd"])
        .output()
        .unwrap();
    let listed = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{listed}");
    assert!(!listed.contains("inotify"), "{listed}");
    assert!(!listed.contains(&*root.to_string_lossy()), "{listed}");
}
