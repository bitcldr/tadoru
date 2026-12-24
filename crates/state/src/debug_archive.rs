//! The archive of a bug report: small files in one folder of a `tar.gz`, written to a new file with
//! mode 0600.
//!
//! The whole archive is made in memory and then goes to a file that this makes at the path itself,
//! so a name that holds anything, a link too, is refused and never written over. Each folder above
//! the file is looked at first, and the file is refused in a root of the server, whose files the
//! server reads and watches.

use std::ffi::OsStr;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, Stat};
use rustix::io::Errno;
use tadoru_core::UnixSeconds;

/// Why an archive was not written.
#[derive(Debug)]
pub enum DebugArchiveError {
    /// The path ends in no name of a file.
    NoName(PathBuf),
    /// The path is in a folder that the server runs on.
    InRoot { path: PathBuf, root: PathBuf },
    /// The path has a file, a folder or a link already.
    Exists(PathBuf),
    /// A step failed, and nothing is left at the path.
    Failed {
        doing: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    /// The write failed, and the file that it made could not be removed.
    Left {
        failed: Box<DebugArchiveError>,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for DebugArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoName(path) => write!(f, "{} names no file", path.display()),
            Self::InRoot { path, root } => write!(
                f,
                "{} is in {}, a root that the server runs on. Write the archive somewhere else",
                path.display(),
                root.display()
            ),
            Self::Exists(path) => write!(
                f,
                "{} is there already, and nothing is written over it. Name another file",
                path.display()
            ),
            Self::Failed {
                doing,
                path,
                source,
            } => write!(f, "{doing} {}: {source}", path.display()),
            Self::Left {
                failed,
                path,
                source,
            } => write!(
                f,
                "{failed}. A part of the archive stays at {}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for DebugArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed { source, .. } | Self::Left { source, .. } => Some(source),
            Self::NoName(_) | Self::InRoot { .. } | Self::Exists(_) => None,
        }
    }
}

/// Write `files`, each by its name and its bytes, in the folder `folder` of a new archive at `path`,
/// with `at` as the time of each. `roots` are the folders that the archive is refused in, at any
/// depth. A root that is not there holds nothing.
///
/// The mode of the file is 0600, whatever the umask is. A failure removes it. A kill in the middle
/// of the write leaves a part of the archive at `path`.
///
/// # Errors
///
/// [`DebugArchiveError`] where the path is refused or a step fails.
pub fn write(
    path: &Path,
    roots: &[&Path],
    folder: &str,
    files: &[(&str, Vec<u8>)],
    at: UnixSeconds,
) -> Result<(), DebugArchiveError> {
    let bytes = packed(folder, files, at).map_err(failed("making the archive", path))?;
    write_with(path, roots, |file| {
        file.write_all(&bytes)?;
        file.sync_all()
    })
}

/// [`write`] with `fill` as the write into the new file, so a test can fail it.
fn write_with(
    path: &Path,
    roots: &[&Path],
    fill: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<(), DebugArchiveError> {
    let name = path
        .file_name()
        .ok_or_else(|| DebugArchiveError::NoName(path.to_path_buf()))?;
    let above = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    // Every step from here on is relative to this descriptor, so the folder that was looked at is
    // the one that the file goes into.
    let folder = rustix::fs::open(
        above,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| failed("opening the folder", above)(errno.into()))?;
    outside(&folder, path, roots)?;

    let file = rustix::fs::openat(
        &folder,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|errno| match errno {
        Errno::EXIST => DebugArchiveError::Exists(path.to_path_buf()),
        errno => failed("creating", path)(errno.into()),
    })?;
    let mut file = std::fs::File::from(file);
    let written = rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600))
        .map_err(std::io::Error::from)
        .and_then(|()| fill(&mut file));
    if let Err(error) = written {
        return Err(removed(
            &folder,
            name,
            &file,
            path,
            failed("writing", path)(error),
        ));
    }
    // The archive is whole on the disk. Where the flush of the folder fails, a power failure in the
    // next moment can lose its name, and the person makes the report again.
    let _ = rustix::fs::fsync(&folder);
    Ok(())
}

fn failed(doing: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> DebugArchiveError {
    let path = path.to_path_buf();
    move |source| DebugArchiveError::Failed {
        doing,
        path,
        source,
    }
}

/// `failed`, with the file `name` removed where it is still `file`, the one that this made.
///
/// Between the look at the name and the removal, a program that can write in the folder can put
/// another file at the name, and the removal then takes that one. The folder is the choice of the
/// person who runs the command, and such a program can remove the file itself.
fn removed(
    folder: &OwnedFd,
    name: &OsStr,
    file: &std::fs::File,
    path: &Path,
    failed: DebugArchiveError,
) -> DebugArchiveError {
    let ours = rustix::fs::fstat(file).and_then(|ours| {
        let named = rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(id(&ours) == id(&named))
    });
    let gone = match ours {
        Ok(true) => rustix::fs::unlinkat(folder, name, AtFlags::empty()),
        Ok(false) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno),
    };
    match gone {
        Ok(()) => failed,
        Err(errno) => DebugArchiveError::Left {
            failed: Box::new(failed),
            path: path.to_path_buf(),
            source: errno.into(),
        },
    }
}

/// The device and the inode, which name one folder whatever its path is.
// The types of the two fields differ between Linux and macOS.
#[allow(clippy::unnecessary_cast)]
fn id(stat: &Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Refuse `path`, whose folder is `folder`, where that folder or one above it is one of `roots`. The
/// folders are compared by what they are and not by their paths, so a link or a second spelling of
/// a path hides no root.
///
/// The walk up stops at nothing but `/`, and it goes from a mount to the folder that it is mounted
/// on. So a bind mount of a root is refused, and a bind mount of a folder inside a root is not seen.
/// The harm there is one new file with mode 0600, beside the files of that folder.
fn outside(folder: &OwnedFd, path: &Path, roots: &[&Path]) -> Result<(), DebugArchiveError> {
    let mut held = Vec::new();
    for root in roots {
        match rustix::fs::stat(*root) {
            Ok(stat) => held.push((id(&stat), *root)),
            Err(Errno::NOENT) => {}
            Err(errno) => return Err(failed("looking at", root)(errno.into())),
        }
    }
    let look = || failed("looking at the folders above", path);
    let mut step = PathBuf::from(".");
    let mut below = None;
    loop {
        let stat = rustix::fs::statat(folder, &step, AtFlags::empty())
            .map_err(|errno| look()(errno.into()))?;
        let here = id(&stat);
        if let Some((_, root)) = held.iter().find(|(root, _)| *root == here) {
            return Err(DebugArchiveError::InRoot {
                path: path.to_path_buf(),
                root: root.to_path_buf(),
            });
        }
        // The folder above `/` is `/` itself.
        if below == Some(here) {
            return Ok(());
        }
        below = Some(here);
        step.push("..");
    }
}

/// The bytes of the archive. No header holds a name or a number of a user of this machine.
fn packed(folder: &str, files: &[(&str, Vec<u8>)], at: UnixSeconds) -> std::io::Result<Vec<u8>> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(gzip);
    for (name, bytes) in files {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o600);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(u64::try_from(at.value()).unwrap_or(0));
        header.set_size(bytes.len() as u64);
        archive.append_data(&mut header, format!("{folder}/{name}"), bytes.as_slice())?;
    }
    archive.into_inner()?.finish()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
