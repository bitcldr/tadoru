//! The check of a restore that it does not replace the only password that opens the PKCS #12 file
//! of the restored revision. A restore with the passphrase puts back the secrets of the archive, so
//! an older archive can put back an older `tls_pkcs12_password` beside a PKCS #12 file that changed
//! since, and the next start stops. The check reads the file that the next start reads, as the
//! restore leaves it. Here the path of the file is walked as the next start resolves it, and the
//! files that the next start can read there after the restore are found.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use state::backup::{Left, PinnedRoot, Root, Setup, Staged, Why};

/// The most links that the walk of the path follows: the lower of the bounds of Linux and macOS.
const MOST_LINKS: usize = 32;

/// The bit of a directory that folds case of its own on Linux, `FS_CASEFOLD_FL`.
#[cfg(target_os = "linux")]
const CASEFOLD: u32 = 0x4000_0000;

/// What a run reads for the check.
pub(super) struct Checked<'a> {
    pub(super) staged: &'a Staged,
    pub(super) pinned: &'a PinnedRoot,
    pub(super) config_root: &'a Path,
    pub(super) setup: &'a Setup,
}

/// Why the check cannot tell what the next start reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cannot {
    Links,
    Unread,
    Process,
    OtherPath,
    Moves,
    FoldsCase,
    NormalForms,
    SideEffect,
    NotAFile,
    Skipped,
}

impl From<Why> for Cannot {
    fn from(why: Why) -> Self {
        match why {
            Why::SideEffect => Self::SideEffect,
            Why::NotAFile => Self::NotAFile,
            Why::Unread => Self::Unread,
        }
    }
}

/// Where the walk of the path ends, as the next start resolves it after the restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Walked {
    /// A path outside both roots, with no link on it.
    Outside(PathBuf),
    InState(PathBuf),
    InConfig(PathBuf),
    /// A part outside both roots is missing, and the restore makes nothing there.
    Missing,
    Unknown(Cannot),
}

/// The state root and the config root as the walk knows them, the state root first.
pub(super) type Identities = [RootId; 2];

/// A root as the walk knows it: the device and the inode of its directory, and on Linux the ID of
/// the mount that holds the directory where the restore opened it. The same directory in another
/// mount is a view of the root by another path, as a bind mount of the whole root gives, and can
/// show mounts below it that the view of the restore lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RootId {
    device: u64,
    inode: u64,
    #[cfg(target_os = "linux")]
    mount: u64,
}

impl RootId {
    /// The root opened as `directory`.
    pub(super) fn of(directory: std::os::fd::BorrowedFd<'_>) -> std::io::Result<Self> {
        let found = rustix::fs::fstat(directory)?;
        #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
        Ok(Self {
            device: found.st_dev as u64,
            inode: found.st_ino as u64,
            #[cfg(target_os = "linux")]
            mount: mount_id(directory, Path::new(""), rustix::fs::AtFlags::EMPTY_PATH)?,
        })
    }

    /// The root at `path`, its links followed.
    pub(super) fn at(path: &Path) -> std::io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let opened = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Self::of(std::os::fd::AsFd::as_fd(&opened))
    }

    /// Whether the directory at the real path `real`, read as `found` with no link followed, is
    /// this directory: `Some(true)` in the mount of the root, `Some(false)` in another mount, and
    /// `None` where it is another directory.
    fn is(&self, real: &Path, found: &std::fs::Metadata) -> std::io::Result<Option<bool>> {
        if (found.dev(), found.ino()) != (self.device, self.inode) {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        let same =
            mount_id(rustix::fs::CWD, real, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)? == self.mount;
        #[cfg(not(target_os = "linux"))]
        let same = {
            let _ = real;
            true
        };
        Ok(Some(same))
    }
}

/// The ID of the mount of `path` from `at`, by `statx`.
#[cfg(target_os = "linux")]
fn mount_id(
    at: std::os::fd::BorrowedFd<'_>,
    path: &Path,
    flags: rustix::fs::AtFlags,
) -> std::io::Result<u64> {
    let found = rustix::fs::statx(at, path, flags, rustix::fs::StatxFlags::MNT_ID)?;
    match found.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0 {
        true => Ok(found.stx_mnt_id),
        false => Err(std::io::Error::other("the kernel gives no mount ID")),
    }
}

/// Whether the directory at the real path `real` lies on a procfs, wherever it is mounted: its
/// names and links give what the process that reads them holds, as `/proc` does.
fn on_procfs(real: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        let opened = rustix::fs::open(
            real,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(rustix::fs::fstatfs(&opened)?.f_type == rustix::fs::PROC_SUPER_MAGIC)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = real;
        Ok(false)
    }
}

/// Resolve `file` one part at a time from `/`, as the kernel resolves it, up to the first
/// directory that is a root: the restore changes nothing outside the roots, so the parts there are
/// read as they are now. The parts inside a root go to the rules of that root. A directory on a
/// procfs, wherever it is mounted, depends on the process that reads it, and so does a root seen
/// in another mount than the one that the restore holds.
pub(super) fn walked(file: &Path, roots: &Identities, setup: &Setup) -> Walked {
    if !file.is_absolute() {
        return Walked::Unknown(Cannot::Process);
    }
    let mut rest = parts(file);
    let mut real = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = rest.pop_front() {
        if part == ".." {
            real.pop();
            continue;
        }
        let next = real.join(&part);
        if by_process(&next) {
            return Walked::Unknown(Cannot::Process);
        }
        let found = match std::fs::symlink_metadata(&next) {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Walked::Missing,
            Err(_) => return Walked::Unknown(Cannot::Unread),
        };
        if found.file_type().is_symlink() {
            links += 1;
            let Ok(target) = std::fs::read_link(&next) else {
                return Walked::Unknown(Cannot::Unread);
            };
            if links > MOST_LINKS {
                return Walked::Unknown(Cannot::Links);
            }
            if target.is_absolute() {
                real = PathBuf::from("/");
            }
            for part in parts(&target).into_iter().rev() {
                rest.push_front(part);
            }
            continue;
        }
        if !found.is_dir() {
            return Walked::Outside(rest.iter().fold(next, |path, part| path.join(part)));
        }
        real = next;
        match on_procfs(&real) {
            Ok(false) => {}
            Ok(true) => return Walked::Unknown(Cannot::Process),
            Err(_) => return Walked::Unknown(Cannot::Unread),
        }
        for (root, at) in [Root::State, Root::Config].into_iter().zip(roots) {
            match at.is(&real, &found) {
                Ok(None) => {}
                Ok(Some(true)) => return inside(root, rest),
                Ok(Some(false)) => return Walked::Unknown(Cannot::OtherPath),
                Err(_) => return Walked::Unknown(Cannot::Unread),
            }
        }
        match setup.inside_a_root(&real) {
            Ok(None) => {}
            Ok(Some(_)) => return Walked::Unknown(Cannot::OtherPath),
            Err(_) => return Walked::Unknown(Cannot::Unread),
        }
    }
    Walked::Outside(real)
}

/// The parts of `path`, with `..` as it is and `.` left out.
fn parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// Whether a path depends on the process that reads it: each path under `/proc`, and the names of
/// `/dev` that give the descriptors of the reader.
fn by_process(path: &Path) -> bool {
    path.starts_with("/proc")
        || ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"]
            .iter()
            .any(|named| path.starts_with(named))
}

/// The rest of a path inside `root`: plain names alone, since the restore can change a link or a
/// directory that a `..` leaves.
fn inside(root: Root, rest: VecDeque<OsString>) -> Walked {
    if rest.iter().any(|part| part == "..") {
        return Walked::Unknown(Cannot::Moves);
    }
    let relative: PathBuf = rest.iter().collect();
    match root {
        Root::State => Walked::InState(relative),
        Root::Config => Walked::InConfig(relative),
    }
}

/// Which file a candidate is, for the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// The file there now, which the restore leaves.
    Now,
    /// The file of the archive that the restore puts there.
    Archive,
    /// The file of the config root there now, which stays where the projection stops first.
    ConfigNow,
    /// The file that the projection of the restored configuration writes there.
    Projected,
}

/// A file that the next start can read at the path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// The file at `path`, judged with the mode `placed` of a placement where it has one.
    File {
        path: PathBuf,
        placed: Option<u32>,
        what: What,
    },
    /// No file is there, and the restore puts none there.
    Absent,
    /// The restore deletes the file at `path`, or can (`certain` false).
    Deleted {
        path: PathBuf,
        certain: bool,
    },
    Unknown(Cannot),
}

/// Whether a path holds a byte of 0x80 or more.
fn outside_ascii(path: &Path) -> bool {
    !path.as_os_str().as_bytes().is_ascii()
}

/// `Some` where the directory at `directory` folds case of its own, or its flags do not read. A
/// directory that is not there, or is no directory, folds nothing.
fn folds_case(directory: &Path) -> Option<Cannot> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let opened = match rustix::fs::open(directory, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return None,
            Err(_) => return Some(Cannot::Unread),
        };
        match rustix::fs::ioctl_getflags(&opened) {
            Ok(found) if found.bits() & CASEFOLD != 0 => Some(Cannot::FoldsCase),
            Ok(_) | Err(Errno::NOTTY | Errno::OPNOTSUPP) => None,
            Err(_) => Some(Cannot::Unread),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        None
    }
}

/// The first directory of `relative` below `root`, the root included, that folds case.
fn folds_case_on_the_way(root: &Path, relative: &Path) -> Option<Cannot> {
    let mut at = root.to_path_buf();
    if let Some(cannot) = folds_case(&at) {
        return Some(cannot);
    }
    for part in relative.parent().into_iter().flat_map(Path::components) {
        at.push(part);
        if let Some(cannot) = folds_case(&at) {
            return Some(cannot);
        }
    }
    None
}

/// The files that the next start can read at `file`.
fn candidates(checked: &Checked<'_>, file: &Path) -> Vec<Candidate> {
    let (Ok(state), Ok(config)) = (
        RootId::of(checked.pinned.descriptor()),
        RootId::at(checked.config_root),
    ) else {
        return vec![Candidate::Unknown(Cannot::Unread)];
    };
    match walked(file, &[state, config], checked.setup) {
        Walked::Outside(path) => vec![Candidate::File {
            path,
            placed: None,
            what: What::Now,
        }],
        Walked::Missing => vec![Candidate::Absent],
        Walked::Unknown(cannot) => vec![Candidate::Unknown(cannot)],
        Walked::InState(relative) => vec![in_state(checked, &relative)],
        Walked::InConfig(relative) => in_config(checked, &relative),
    }
}

/// The file that the restore leaves at `relative` in the state root.
fn in_state(checked: &Checked<'_>, relative: &Path) -> Candidate {
    let staged = checked.staged;
    let mut parts = relative.components();
    // A restore deletes the copies of the secondary zones in the directory of each zone.
    if parts
        .next()
        .is_some_and(|first| first.as_os_str() == zone_store::zones::DIR)
        && parts.count() >= 2
    {
        return Candidate::Unknown(Cannot::SideEffect);
    }
    if checked.setup.folds_normal_forms(Root::State)
        && (outside_ascii(relative)
            || staged
                .manifest
                .entries
                .iter()
                .any(|entry| outside_ascii(&entry.path)))
    {
        return Candidate::Unknown(Cannot::NormalForms);
    }
    let root = checked.pinned.path();
    if let Some(cannot) = folds_case_on_the_way(root, relative) {
        return Candidate::Unknown(cannot);
    }
    match state::backup::left_at(staged, checked.pinned, relative) {
        Left::Stays => Candidate::File {
            path: root.join(relative),
            placed: None,
            what: What::Now,
        },
        // The placement refuses a link, or an entry that is neither a file nor a directory, at the
        // name or on the way, after the mark and the sweep: the staged file is not what the next
        // start reads then.
        Left::Placed { staged, mode } => match placeable(checked.pinned, relative) {
            Ok(()) => Candidate::File {
                path: staged,
                placed: Some(mode),
                what: What::Archive,
            },
            Err(cannot) => Candidate::Unknown(cannot),
        },
        Left::Removed => Candidate::Deleted {
            path: root.join(relative),
            certain: true,
        },
        Left::Unknown(why) => Candidate::Unknown(why.into()),
    }
}

/// Whether the restore can place a file at `relative` in the pinned state root: each part on the
/// way is a directory or missing, and the entry at the name a regular file or missing, each read
/// through directories opened from the handle of the root with no link followed.
fn placeable(pinned: &PinnedRoot, relative: &Path) -> Result<(), Cannot> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut opened = rustix::fs::openat(pinned.descriptor(), ".", flags, Mode::empty())
        .map_err(|_| Cannot::Unread)?;
    let parts: Vec<_> = relative.components().collect();
    let Some((last, way)) = parts.split_last() else {
        return Err(Cannot::NotAFile);
    };
    for part in way {
        opened = match rustix::fs::openat(&opened, part.as_os_str(), flags, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::NOTDIR | Errno::LOOP) => return Err(Cannot::NotAFile),
            Err(_) => return Err(Cannot::Unread),
        };
    }
    match rustix::fs::statat(&opened, last.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile => Ok(()),
        Ok(_) => Err(Cannot::NotAFile),
        Err(Errno::NOENT) => Ok(()),
        Err(_) => Err(Cannot::Unread),
    }
}

/// The most bytes of a file of the config root that the check compares with the file of the
/// generation: those of a PKCS #12 file that a start reads.
const MOST_COMPARED: u64 = 64 * 1024;

/// Whether the files at `one` and `other` hold the same bytes. Each must be a regular file of at
/// most 64 KiB, opened with no link followed and with no wait on a pipe, and read whole. Any other
/// entry, or a read that fails, is not the same: two reads that fail never count as equal.
pub(super) fn same_bytes(one: &Path, other: &Path) -> bool {
    match (small_file(one), small_file(other)) {
        (Some(one), Some(other)) => *one == *other,
        _ => false,
    }
}

/// The bytes of the regular file at `path` of at most [`MOST_COMPARED`] bytes, in a buffer that is
/// wiped when it drops.
fn small_file(path: &Path) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read as _;
    let opened = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let found = rustix::fs::fstat(&opened).ok()?;
    if FileType::from_raw_mode(found.st_mode) != FileType::RegularFile
        || u64::try_from(found.st_size).map_or(true, |size| size > MOST_COMPARED)
    {
        return None;
    }
    // Room for the whole read up front, so no copy of the bytes is left behind by a growth.
    let mut bytes =
        zeroize::Zeroizing::new(Vec::with_capacity(usize::try_from(MOST_COMPARED + 1).ok()?));
    std::fs::File::from(opened)
        .take(MOST_COMPARED + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (u64::try_from(bytes.len()).ok()? <= MOST_COMPARED).then_some(bytes)
}

/// The files that the restore can leave at `relative` in the config root: the file there now, as a
/// projection that stops before it leaves it, and the file that the projection leaves.
fn in_config(checked: &Checked<'_>, relative: &Path) -> Vec<Candidate> {
    let root = checked.config_root;
    if config::check_file_name(relative, root).is_err() {
        return vec![Candidate::Unknown(Cannot::Skipped)];
    }
    let generation = checked
        .staged
        .directory
        .path()
        .join("state/generations")
        .join(checked.staged.manifest.revision.value().to_string());
    if checked.setup.folds_normal_forms(Root::Config)
        && (outside_ascii(relative) || names_outside_ascii(&generation))
    {
        return vec![Candidate::Unknown(Cannot::NormalForms)];
    }
    let mut at = root.to_path_buf();
    for part in relative.components() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(found) if found.file_type().is_symlink() => {
                return vec![Candidate::Unknown(Cannot::Moves)];
            }
            Ok(found) if found.is_dir() => {}
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return vec![Candidate::Unknown(Cannot::Unread)],
        }
    }
    if let Some(cannot) = folds_case_on_the_way(root, relative) {
        return vec![Candidate::Unknown(cannot)];
    }
    let here = root.join(relative);
    let now = std::fs::symlink_metadata(&here).ok();
    let carried = generation.join(relative);
    match (std::fs::symlink_metadata(&carried).ok(), now) {
        (Some(_), Some(now)) => match same_bytes(&carried, &here) {
            true => vec![Candidate::File {
                path: here,
                placed: None,
                what: What::Now,
            }],
            false => vec![
                Candidate::File {
                    path: here,
                    placed: None,
                    what: What::ConfigNow,
                },
                Candidate::File {
                    path: carried,
                    placed: Some(zone_store::CONFIG_FILE_MODE & now.mode() & 0o777),
                    what: What::Projected,
                },
            ],
        },
        (Some(_), None) => vec![
            Candidate::Absent,
            Candidate::File {
                path: carried,
                placed: Some(zone_store::CONFIG_FILE_MODE),
                what: What::Projected,
            },
        ],
        (None, Some(_)) => vec![
            Candidate::File {
                path: here.clone(),
                placed: None,
                what: What::ConfigNow,
            },
            Candidate::Deleted {
                path: here,
                certain: false,
            },
        ],
        (None, None) => vec![Candidate::Absent],
    }
}

/// Whether a name under `directory` holds a byte of 0x80 or more, or the directory does not read.
fn names_outside_ascii(directory: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return true;
    };
    entries.into_iter().any(|entry| {
        let Ok(entry) = entry else {
            return true;
        };
        outside_ascii(Path::new(&entry.file_name()))
            || entry
                .file_type()
                .is_ok_and(|kind| kind.is_dir() && names_outside_ascii(&entry.path()))
    })
}
