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
/// process names it, and the kernel saw no event of a file of the old log at all: no open, no close,
/// no change and no file made. Only an open of another process does not count, where the kernel says
/// that it came from one. The test drains the events before its own read of the bytes. Four checks
/// apart, in that order. Breaks: write a byte to the staged copy, and its bytes differ; make its
/// `-wal`, and the side file shows; hold it open with `rusqlite::Connection::open` through the run,
/// and the descriptor shows; open it, read it and drop the connection, and the kernel saw the open
/// and the close after a write; open it read only right as the stage returns, read it and drop the
/// connection, and the kernel saw the open and the close with no write.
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
                    watched.borrow().as_ref().expect("the watch of the stage"),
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

/// What the kernel of Linux shows of the staged copy: the events of the staged folder, and the
/// descriptors of this process in `/proc/self/fd`. Another system has neither, so there the test
/// keeps the checks of the bytes and of the side files alone.
///
/// A scanner of the machine opens each new file a moment after its write, and inotify does not say
/// who opened a file. fanotify does: without root it gives the process ID of an event of the process
/// that watches, and 0 for every other process. Where the kernel or the file system refuses
/// fanotify, inotify watches, and every event counts.
#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

    /// The watch of one folder.
    pub(super) enum Watch {
        /// fanotify, which says whether this process made an event.
        Owners(OwnedFd),
        /// inotify, which does not.
        Any(OwnedFd),
    }

    /// An event of a file of the old log: its name, its flags, and the process that made it where
    /// the kernel says so. The two interfaces give each flag of this watch the same bit.
    pub(super) type Event = (String, ReadFlags, Option<u32>);

    /// What the kernel saw.
    #[derive(Debug)]
    pub(super) struct Seen {
        /// Whether a descriptor of this process names the staged copy.
        pub(super) held: bool,
        /// The events that count against the restore.
        pub(super) counted: Vec<Event>,
        /// The opens and the closes with no write of another process.
        pub(super) of_others: Vec<Event>,
    }

    /// A watch of the folder `state`: each open and each close of a file in it, each change, and
    /// each file made.
    pub(super) fn watch(state: &Path) -> Watch {
        let of = WatchFlags::OPEN
            | WatchFlags::MODIFY
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::CLOSE_NOWRITE
            | WatchFlags::CREATE;
        match owners(state, u64::from(of.bits())) {
            Ok(group) => Watch::Owners(group),
            Err(error) => {
                eprintln!("no fanotify here ({error}): an open of another process counts too");
                let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
                inotify::add_watch(&fd, state, of).unwrap();
                Watch::Any(fd)
            }
        }
    }

    /// A group of fanotify that watches the files of `folder` for the events `of`.
    #[allow(unsafe_code)]
    fn owners(folder: &Path, of: u64) -> std::io::Result<OwnedFd> {
        let path = CString::new(folder.as_os_str().as_bytes())?;
        // SAFETY: the call takes two numbers and no pointer.
        let group = unsafe {
            libc::fanotify_init(
                libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_DFID_NAME,
                0,
            )
        };
        if group < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the call before returned this descriptor, and nothing else owns it.
        let group = unsafe { OwnedFd::from_raw_fd(group) };
        // SAFETY: `group` is open, and `path` is a C string that lives through the call.
        let marked = unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD,
                of | libc::FAN_EVENT_ON_CHILD,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if marked < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(group)
    }

    /// Each event that waits in `group`, a group of fanotify.
    fn events_of_owners(group: &OwnedFd) -> Vec<Event> {
        let number = |bytes: &[u8]| u32::from_ne_bytes(bytes.try_into().unwrap());
        let mut events = Vec::new();
        let mut buffer = [0_u8; 16_384];
        loop {
            let read = match rustix::io::read(group, &mut buffer) {
                Ok(read) => read,
                Err(rustix::io::Errno::AGAIN) => return events,
                Err(error) => panic!("the events of fanotify: {error}"),
            };
            let mut rest = &buffer[..read];
            while !rest.is_empty() {
                // The head: a length of 4 bytes, the version, a byte of nothing, the length of the
                // head in 2 bytes, the mask in 8, a descriptor in 4 and the process in 4.
                let (event, after) = rest.split_at(number(&rest[..4]) as usize);
                rest = after;
                let head = usize::from(u16::from_ne_bytes([event[6], event[7]]));
                let mask = u64::from_ne_bytes(event[8..16].try_into().unwrap());
                let flags = ReadFlags::from_bits_retain(u32::try_from(mask).unwrap());
                let info = &event[head..];
                // The record of the name: its kind, a byte of nothing, its length in 2 bytes, the
                // file system in 8, the length of the handle in 4, its kind in 4, the handle, and
                // the name with a zero at its end. An overflow of the queue has no record.
                let name = if info.is_empty() {
                    String::new()
                } else {
                    assert_eq!(info[0], libc::FAN_EVENT_INFO_TYPE_DFID_NAME, "{info:?}");
                    let name = &info[20 + number(&info[12..16]) as usize..];
                    let end = name.iter().position(|byte| *byte == 0).unwrap();
                    String::from_utf8_lossy(&name[..end]).into_owned()
                };
                events.push((name, flags, Some(number(&event[20..24]))));
            }
        }
    }

    /// Each event that waits in `queue`, a queue of inotify.
    fn events_of_any(queue: &OwnedFd) -> Vec<Event> {
        let mut events = Vec::new();
        let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(queue, &mut buffer);
        loop {
            match reader.next() {
                Ok(event) => {
                    let name = event
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    events.push((name, event.events(), None));
                }
                Err(rustix::io::Errno::AGAIN) => return events,
                Err(error) => panic!("the events of inotify: {error}"),
            }
        }
    }

    /// The events of `watch` of the files of the old log, drained, and then whether a descriptor
    /// of this process names the staged copy of `state`. An event of another process is set apart
    /// only where it is an open or a close with no write: a change counts, whoever made it. The
    /// restore starts no program, so no process of its own hides among the others.
    pub(super) fn seen(state: &Path, watch: &Watch) -> Seen {
        let events = match watch {
            Watch::Owners(group) => events_of_owners(group),
            Watch::Any(queue) => events_of_any(queue),
        };
        let reads = ReadFlags::OPEN | ReadFlags::CLOSE_NOWRITE;
        let (of_others, counted) = events
            .into_iter()
            .filter(|(name, flags, _)| {
                name.starts_with(query_log::FILE) || flags.contains(ReadFlags::QUEUE_OVERFLOW)
            })
            .partition(|(_, flags, process)| {
                reads.contains(*flags) && process.is_some_and(|id| id != std::process::id())
            });
        let staged = std::fs::canonicalize(state.join(query_log::FILE)).unwrap();
        let held = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .any(|target| target == staged);
        Seen {
            held,
            counted,
            of_others,
        }
    }

    /// No descriptor names the staged copy, and no event of a file of the old log counts.
    pub(super) fn assert_untouched(seen: &Seen) {
        assert!(
            !seen.held,
            "a descriptor of the restore holds the staged copy"
        );
        assert!(
            seen.counted.is_empty(),
            "the restore opened, changed or made a file of the old log: {seen:?}"
        );
    }
}

/// The watch of the staged folder sets apart an open of another process, and only that: an open of
/// this process counts, and so do a change and a new side file of another process. Where the kernel
/// does not say who made an event, the open of another process counts too. Breaks: set apart each
/// open, and the open of this process no longer counts; set apart each event of another process, and
/// its change no longer counts; set apart an event with no process, and the watch of inotify counts
/// no open.
#[cfg(target_os = "linux")]
#[test]
fn the_watch_sets_apart_only_an_open_of_another_process() {
    use rustix::fs::inotify::ReadFlags;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(query_log::FILE);
    std::fs::write(&file, b"the old log").unwrap();
    let watch = linux::watch(dir.path());
    let knows = matches!(watch, linux::Watch::Owners(_));
    let other = |script: &str| {
        let ran = std::process::Command::new("sh")
            .args(["-c", script, "sh"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(ran.success(), "{script}");
        linux::seen(dir.path(), &watch)
    };
    let has =
        |events: &[linux::Event], flag| events.iter().any(|(_, flags, _)| flags.contains(flag));

    let read = other("read -r line < \"$1\" || test -n \"$line\"");
    assert_eq!(has(&read.of_others, ReadFlags::OPEN), knows, "{read:?}");
    assert_eq!(read.counted.is_empty(), knows, "{read:?}");

    drop(std::fs::File::open(&file).unwrap());
    let own = linux::seen(dir.path(), &watch);
    assert!(has(&own.counted, ReadFlags::OPEN), "{own:?}");

    let changed = other("echo more >> \"$1\"");
    assert!(has(&changed.counted, ReadFlags::MODIFY), "{changed:?}");
    let made = other(": > \"$1-wal\"");
    assert!(has(&made.counted, ReadFlags::CREATE), "{made:?}");
}

/// Another system than Linux sees nothing of the kernel.
#[cfg(not(target_os = "linux"))]
mod linux {
    use std::path::Path;

    pub(super) type Watch = ();
    pub(super) type Seen = ();

    pub(super) fn watch(_: &Path) -> Watch {}

    pub(super) fn seen(_: &Path, (): &Watch) -> Seen {}

    pub(super) fn assert_untouched((): &Seen) {}
}
