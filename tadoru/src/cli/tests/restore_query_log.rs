//! What a restore does with `telemetry.sqlite`, the query log of an older build, in an archive: it
//! holds it back, never opens it as a database, and says so in one line of its report, in the
//! preview and in the run, whatever its plan of the tree. The file of the node at that name stays.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use super::restore_side_files::{with_a_listed, with_a_listed_copy};
use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};

/// The line of the report on the old file.
const OLD_LOG_LINE: &str = "this archive holds telemetry.sqlite, the query log of an older build, \
                            which this server no longer reads. The restore leaves it in the \
                            archive, and the file of this node at that name stays as it is";

/// The bytes, the mode and the inode of the file at `path`.
fn found(path: &Path) -> (Vec<u8>, u32, u64) {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (
        std::fs::read(path).unwrap(),
        metadata.mode(),
        metadata.ino(),
    )
}

/// `telemetry.sqlite` of an older build in the state root of `roots`, with a mode of its own.
fn an_old_log_here(roots: &Roots) -> PathBuf {
    let node = roots.state.path.join(query_log::FILE);
    std::fs::write(&node, b"the query log of an older build of this node").unwrap();
    std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o640)).unwrap();
    node
}

/// A restore of an archive whose manifest lists `telemetry.sqlite` goes on, holds the file back,
/// and leaves the file of the node at that name with its bytes, its mode and its inode. The stage
/// says that it holds one, and the preview does not name it as replaced. Break: no hold of the old
/// file at the stage, and the restore writes the file of the archive over the one of the node.
#[test]
fn a_restore_holds_back_the_old_log_of_an_archive() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_a_listed(&archive, &crafted, query_log::FILE);
    let node = an_old_log_here(&roots);
    let before = found(&node);

    let staged = state::backup::stage(&crafted, "0.1.0", None).unwrap();
    assert!(staged.holds_old_log());
    assert!(!state::backup::would_replace(&staged, &roots.state.path).contains(&node));
    drop(staged);

    restore(&roots, &crafted, None, true, "0.1.0").unwrap();
    assert_eq!(found(&node), before);
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// An archive with the tree and `telemetry.sqlite`, restored where `telemetry.place` does not
/// read, so the plan leaves the tree out: the preview and the run each say the line of the old
/// file in their report, beside the line of the plan, and the file of the node keeps its bytes,
/// its mode and its inode. An archive that holds no old file gives no such line. Break: say the
/// line only where the plan keeps the tree, and neither report holds it.
#[test]
fn a_restore_names_the_old_log_whatever_its_plan_of_the_tree() {
    let (dir, roots) = adopted();
    super::restore_tree::a_tree(&roots);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(roots.state.path.join(query_log::backup::TREE)).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_a_listed(&archive, &crafted, query_log::FILE);
    std::fs::write(roots.state.path.join("telemetry.place"), b"damaged\n").unwrap();
    let node = an_old_log_here(&roots);
    let before = found(&node);
    for yes in [false, true] {
        let mut report = Vec::new();
        restore_reporting(&roots, &crafted, None, yes, "0.1.0", &mut report).unwrap();
        let said = String::from_utf8(report).unwrap();
        assert!(
            said.contains("the query log of the archive is left out"),
            "{yes}: {said}"
        );
        assert!(said.contains(OLD_LOG_LINE), "{yes}: {said}");
        assert_eq!(found(&node), before, "{yes}");
    }

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(!said.contains("query log of an older build"), "{said}");
}

/// A stop at each act of the publication of the state file, then the same archive with `--yes`
/// again, where the archive holds `telemetry.sqlite`: each run again says the line of the old file
/// once, also the run that finds the marker of the publication, finishes it, and takes no mark of
/// its own. The file of the node at that name keeps its bytes, its mode and its inode. Break: say
/// the line only after the mark, and the run that finishes a publication says none.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_a_stop_in_the_publication_names_the_old_log_once() {
    let mut finished = 0;
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let crafted = dir.path().join("crafted.tar.gz");
        with_a_listed(&archive, &crafted, query_log::FILE);
        let node = an_old_log_here(&roots);
        let before = found(&node);
        state::publish::stop_after_act(act);
        let _ = restore(&roots, &crafted, None, true, "0.1.0");
        if roots.state.path.join(state::publish::MARKER).exists() {
            finished += 1;
        }
        let mut report = Vec::new();
        restore_reporting(&roots, &crafted, None, true, "0.1.0", &mut report)
            .unwrap_or_else(|error| panic!("{act}: {error}"));
        let said = String::from_utf8(report).unwrap();
        assert_eq!(said.matches(OLD_LOG_LINE).count(), 1, "{act}: {said}");
        assert_eq!(found(&node), before, "{act}");
    }
    assert!(finished > 0, "a stop left a marker of the publication");
}

/// A restore of an archive whose `telemetry.sqlite` is a real SQLite database never opens the
/// staged copy: from the moment the stage returns the checked archive, before the restore reads any
/// staged file, to the last step of the run, before the staging goes, the staged file keeps the
/// bytes of the archive and no side file stands beside it. On Linux, also no descriptor of this
/// process names it, and inotify sees no event of a file of the old log at all: no open, no close,
/// no change and no file made. The test drains the events before its own read of the bytes. Four
/// checks apart, in that order. Breaks: write a byte to the staged copy, and its bytes differ; make
/// its `-wal`, and the side file shows; hold it open with `rusqlite::Connection::open` through the
/// run, and the descriptor shows; open it, read it and drop the connection, and inotify sees the
/// open and the close after a write; open it read only right as the stage returns, read it and drop
/// the connection, and inotify sees the open and the close with no write.
#[test]
fn a_restore_never_opens_the_staged_old_log() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    let database = |path: &Path| path.extension().is_some_and(|end| end == "sqlite");
    with_a_listed_copy(&archive, &crafted, query_log::FILE, database);
    let staged = state::backup::stage(&crafted, "0.1.0", None).unwrap();
    let archived =
        std::fs::read(staged.directory.path().join("state").join(query_log::FILE)).unwrap();
    assert_eq!(&archived[..16], b"SQLite format 3\0", "a real database");
    drop(staged);

    // What the last step saw: the bytes of the staged copy, the names of its side files that
    // stand, and on Linux what the kernel saw.
    type Seen = Option<(Vec<u8>, Vec<String>, linux::Seen)>;
    let root: Rc<RefCell<Option<PathBuf>>> = Rc::default();
    let watch: Rc<RefCell<Option<linux::Watch>>> = Rc::default();
    let seen: Rc<RefCell<Seen>> = Rc::default();
    let (at, watching) = (Rc::clone(&root), Rc::clone(&watch));
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |state: &Path| {
            *at.borrow_mut() = Some(state.to_path_buf());
            *watching.borrow_mut() = Some(linux::watch(state));
        }));
    });
    let (at, into, watched) = (Rc::clone(&root), Rc::clone(&seen), Rc::clone(&watch));
    crate::cli::restore::RESTORE_RUNS_AT.with(|runs| {
        *runs.borrow_mut() = Some((
            "after the reconcile",
            Box::new(move || {
                let state = at.borrow().clone().expect("the stage");
                // The kernel first, before any read of this test opens the staged copy.
                let kernel = linux::seen(
                    &state,
                    watched.borrow_mut().take().expect("the watch of the stage"),
                );
                let file = std::fs::read(state.join(query_log::FILE)).unwrap();
                let sides = ["-wal", "-shm", "-journal"]
                    .iter()
                    .map(|side| format!("{}{side}", query_log::FILE))
                    .filter(|name| state.join(name).exists())
                    .collect();
                *into.borrow_mut() = Some((file, sides, kernel));
            }),
        ));
    });
    let ran = restore(&roots, &crafted, None, true, "0.1.0");
    crate::cli::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| *hook.borrow_mut() = None);
    ran.unwrap();
    let (file, sides, kernel) = seen.borrow_mut().take().expect("the last step ran");
    assert!(file == archived, "the staged copy changed");
    assert!(sides.is_empty(), "{sides:?}");
    linux::assert_untouched(&kernel);
}

/// What the kernel of Linux shows of the staged copy: a watch of inotify on the staged folder, and
/// the descriptors of this process in `/proc/self/fd`. Another system has neither, so there the test
/// keeps the checks of the bytes and of the side files alone.
#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;

    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

    pub(super) type Watch = std::os::fd::OwnedFd;

    /// Whether a descriptor of this process names the staged copy, and each event of a file of the
    /// old log, with its name and its flags.
    pub(super) type Seen = (bool, Vec<(String, ReadFlags)>);

    /// A watch of the folder `state`: each open and each close of a file in it, each change, and
    /// each file made.
    pub(super) fn watch(state: &Path) -> Watch {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
        inotify::add_watch(
            &fd,
            state,
            WatchFlags::OPEN
                | WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::CLOSE_NOWRITE
                | WatchFlags::CREATE,
        )
        .unwrap();
        fd
    }

    /// The events of `watch` of the files of the old log, drained, and then whether a descriptor
    /// of this process names the staged copy of `state`.
    pub(super) fn seen(state: &Path, watch: Watch) -> Seen {
        let mut events = Vec::new();
        let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&watch, &mut buffer);
        while let Ok(event) = reader.next() {
            let name = event
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with(query_log::FILE) {
                events.push((name, event.events()));
            }
        }
        let staged = std::fs::canonicalize(state.join(query_log::FILE)).unwrap();
        let held = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .any(|target| target == staged);
        (held, events)
    }

    /// No descriptor names the staged copy, and no event of a file of the old log came.
    pub(super) fn assert_untouched((held, events): &Seen) {
        assert!(!held, "a descriptor of the restore holds the staged copy");
        assert!(
            events.is_empty(),
            "the restore opened, changed or made a file of the old log: {events:?}"
        );
    }
}

/// Another system than Linux sees nothing of the kernel.
#[cfg(not(target_os = "linux"))]
mod linux {
    use std::path::Path;

    pub(super) type Watch = ();
    pub(super) type Seen = ();

    pub(super) fn watch(_: &Path) -> Watch {}

    pub(super) fn seen(_: &Path, (): Watch) -> Seen {}

    pub(super) fn assert_untouched((): &Seen) {}
}
