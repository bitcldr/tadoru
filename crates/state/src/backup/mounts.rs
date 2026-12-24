//! The mount table of Linux, `/proc/self/mountinfo`, and the place of a path in it: the device of
//! its mount and its path from the top of that device. Two paths that a bind mount makes into one
//! directory have one place. The mount of a path is the one whose ID `statx` gives for it, never
//! the mount whose point is the longest prefix of the path, which a mount that another covers can
//! be.

use std::io::Read as _;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::setup;

/// The most bytes of the table that the check reads. A table past it is refused.
const MOST_TABLE: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::backup) struct Mount {
    pub(in crate::backup) id: u64,
    pub(in crate::backup) parent: u64,
    pub(in crate::backup) device: (u32, u32),
    /// The directory of the device that the mount shows.
    pub(in crate::backup) root: PathBuf,
    pub(in crate::backup) point: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    device: (u32, u32),
    path: PathBuf,
}

#[derive(Debug)]
pub(in crate::backup) struct Places {
    mounts: Vec<Mount>,
    roots: [Place; 2],
    /// The mount IDs that a test gives for the paths that it asks about, with each other path
    /// outside both roots. A real check gives none, and asks `statx`.
    pub(in crate::backup) given: Option<Vec<(PathBuf, u64)>>,
}

fn invalid(why: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why)
}

/// The mounts of `/proc/self/mountinfo`, read whole.
pub(in crate::backup) fn table() -> std::io::Result<Vec<Mount>> {
    let mut text = Vec::new();
    std::fs::File::open("/proc/self/mountinfo")?
        .take(MOST_TABLE + 1)
        .read_to_end(&mut text)?;
    parsed(&text)
}

/// The mounts of the text of a table. A table past the bound, one cut short of its last line
/// end, and one with a line that does not parse are refused.
pub(in crate::backup) fn parsed(text: &[u8]) -> std::io::Result<Vec<Mount>> {
    if text.len() as u64 > MOST_TABLE {
        return Err(invalid(String::from("it is larger than 4 MiB")));
    }
    let Some(body) = text.strip_suffix(b"\n") else {
        return Err(invalid(String::from("it is empty or cut short")));
    };
    body.split(|byte| *byte == b'\n')
        .enumerate()
        .map(|(at, line)| {
            mount(line).ok_or_else(|| invalid(format!("its line {} does not parse", at + 1)))
        })
        .collect()
}

/// One line: the mount ID, the ID of its parent, `major:minor`, the root, the mount point, the
/// options, the optional fields up to `-`, and then the type, the source and the options of the
/// device.
fn mount(line: &[u8]) -> Option<Mount> {
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
    let [id, parent, device, root, point, _, rest @ ..] = fields.as_slice() else {
        return None;
    };
    let separator = rest.iter().position(|field| *field == b"-")?;
    if rest.len() < separator + 4 {
        return None;
    }
    let number = |field: &[u8]| std::str::from_utf8(field).ok()?.parse::<u64>().ok();
    let (major, minor) = std::str::from_utf8(device).ok()?.split_once(':')?;
    let point = unescaped(point)?;
    point.is_absolute().then_some(())?;
    Some(Mount {
        id: number(id)?,
        parent: number(parent)?,
        device: (major.parse().ok()?, minor.parse().ok()?),
        root: unescaped(root)?,
        point,
    })
}

/// A field with its octal escapes undone, as `\040` for a space. A backslash that starts no
/// escape of three octal digits does not parse.
fn unescaped(field: &[u8]) -> Option<PathBuf> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut at = 0;
    while let Some(byte) = field.get(at) {
        if *byte != b'\\' {
            bytes.push(*byte);
            at += 1;
            continue;
        }
        let digits = field.get(at + 1..at + 4)?;
        let mut value: u32 = 0;
        for digit in digits {
            (b'0'..=b'7').contains(digit).then_some(())?;
            value = value * 8 + u32::from(digit - b'0');
        }
        bytes.push(u8::try_from(value).ok()?);
        at += 4;
    }
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes)))
}

/// The mount ID of the directory at the real path `real`, by `statx`.
pub(in crate::backup) fn mount_id_at(real: &Path) -> std::io::Result<u64> {
    mount_id(rustix::fs::CWD, real, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
}

/// Whether the places of two roots overlap, each given as a directory that stands, by its real
/// path and the ID of its mount, and the rest of the path of the root below it, empty for a root
/// that stands: one device, and one path is the other or lies below it, by parts. So two roots
/// that a restore would make below two bind mounts of one directory overlap, as they would be one.
pub(in crate::backup) fn places_overlap(
    mounts: &[Mount],
    roots: [(&Path, u64, &Path); 2],
) -> std::io::Result<bool> {
    let [one, other] = roots.map(|(real, id, rest)| {
        place(mounts, id, real).map(|found| Place {
            device: found.device,
            path: found.path.join(rest),
        })
    });
    let (one, other) = (one?, other?);
    Ok(one.device == other.device
        && (one.path.starts_with(&other.path) || other.path.starts_with(&one.path)))
}

/// The mount ID of the open directory `directory`, by `statx`.
pub(in crate::backup) fn mount_id_of(directory: BorrowedFd<'_>) -> std::io::Result<u64> {
    mount_id(directory, Path::new(""), rustix::fs::AtFlags::EMPTY_PATH)
}

fn mount_id(at: BorrowedFd<'_>, path: &Path, flags: rustix::fs::AtFlags) -> std::io::Result<u64> {
    let found = rustix::fs::statx(at, path, flags, rustix::fs::StatxFlags::MNT_ID)?;
    match found.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0 {
        true => Ok(found.stx_mnt_id),
        false => Err(std::io::Error::other(
            "the kernel gives no mount ID, which Linux 5.8 and later give",
        )),
    }
}

/// Whether the open directory `inner` lies at or below the place of the open directory `outer`. A
/// bind mount of a directory inside `outer` does, wherever it is mounted.
pub(in crate::backup) fn lies_in(
    inner: BorrowedFd<'_>,
    outer: BorrowedFd<'_>,
) -> std::io::Result<bool> {
    let mounts = table()?;
    let placed = |directory: BorrowedFd<'_>| {
        let found = setup::identity(&rustix::fs::fstat(directory)?);
        let path = setup::kernel_path(directory, found)?;
        place(&mounts, mount_id_of(directory)?, &path)
    };
    let (inner, outer) = (placed(inner)?, placed(outer)?);
    Ok(inner.device == outer.device && inner.path.starts_with(&outer.path))
}

impl Places {
    /// The places of the two roots, each at its real path and in the mount of its ID.
    pub(in crate::backup) fn of(
        mounts: Vec<Mount>,
        roots: [(&Path, u64); 2],
    ) -> std::io::Result<Self> {
        let [(state, state_id), (config, config_id)] = roots;
        let state = place(&mounts, state_id, state)?;
        let config = place(&mounts, config_id, config)?;
        Ok(Self {
            mounts,
            roots: [state, config],
            given: None,
        })
    }

    /// Whether the places of the roots overlap: one device, and one path is the other or lies
    /// below it, by parts.
    pub(in crate::backup) fn overlap(&self) -> bool {
        let [state, config] = &self.roots;
        state.device == config.device
            && (state.path.starts_with(&config.path) || config.path.starts_with(&state.path))
    }

    /// The index of the root, the state root first, whose place holds the place of the directory
    /// at `real`.
    pub(in crate::backup) fn inside(&self, real: &Path) -> std::io::Result<Option<usize>> {
        let id = match self.given_id(real) {
            Some(given) => match given {
                Some(id) => id,
                None => return Ok(None),
            },
            None => mount_id_at(real)?,
        };
        let found = place(&self.mounts, id, real)?;
        Ok(self
            .roots
            .iter()
            .position(|place| place.device == found.device && found.path.starts_with(&place.path)))
    }

    /// The mount ID that a test gave for `real`: `Some(None)` for a path that it did not give.
    fn given_id(&self, real: &Path) -> Option<Option<u64>> {
        let given = self.given.as_ref()?;
        Some(
            given
                .iter()
                .find(|(path, _)| path == real)
                .map(|(_, id)| *id),
        )
    }
}

/// The place of the real path `real`, whose mount has the ID `id`. The mount must be in the
/// table once, each mount from it up to the top must lie at a point below that of its parent,
/// and `real` must lie at or below its point. Else the table does not say where `real` is.
fn place(mounts: &[Mount], id: u64, real: &Path) -> std::io::Result<Place> {
    let find = |id: u64| {
        let mut found = mounts.iter().filter(|mount| mount.id == id);
        match (found.next(), found.next()) {
            (Some(mount), None) => Ok(Some(mount)),
            (None, _) => Ok(None),
            (Some(_), Some(_)) => Err(invalid(format!("it names the mount ID {id} twice"))),
        }
    };
    let Some(mount) = find(id)? else {
        return Err(invalid(format!(
            "it holds no mount of ID {id}, the mount of {}",
            real.display()
        )));
    };
    let mut at = mount;
    let mut steps = 0;
    while let Some(parent) = find(at.parent)?.filter(|parent| parent.id != at.id) {
        if !at.point.starts_with(&parent.point) || steps > mounts.len() {
            return Err(invalid(format!(
                "the mount at {} does not lie under the mounts above it",
                at.point.display()
            )));
        }
        at = parent;
        steps += 1;
    }
    if at.point != Path::new("/") {
        return Err(invalid(format!(
            "the mounts above {} do not reach the top",
            mount.point.display()
        )));
    }
    let rest = real.strip_prefix(&mount.point).map_err(|_| {
        invalid(format!(
            "{} does not lie under the point of its mount, {}",
            real.display(),
            mount.point.display()
        ))
    })?;
    Ok(Place {
        device: mount.device,
        path: mount.root.join(rest),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "mounts_tests.rs"]
pub(in crate::backup) mod tests;
