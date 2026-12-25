//! The walk of the staged state root of a restore after its stream: each name that `tar` wrote, held
//! to the manifest and to the names that only a node writes, before any staged database opens.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use super::{
    Manifest, Message, OUTSIDE_ASCII_REFUSAL, SIDE_FILE_REFUSAL, StoreError, UNLISTED_REFUSAL,
    database_place, key_files, keys, query_log, reserved, side_file,
};

/// Refuse what `tar` unpacked beside the manifest, whether the manifest lists it or not, before any
/// staged database opens:
///
/// - at the top of `staging`, any name but `manifest.json`, a regular file, `manifest.mac`, a
///   regular file where `mac` says that the head held one, and `state`, a directory that is no
///   link. The restore makes the scratch stores of the serial witness beside `state`, so a planted
///   directory there would hold a side file of one;
/// - in `state`, walked through directory handles that follow no link: a first part under a name
///   that [`reserved`] gives; outside `generations/`, a name outside ASCII or the name of a side
///   file of a database; any link, which would take the checks and the opens of a file that the
///   manifest lists to another place, under any spelling on a volume that ignores case; and any
///   entry that `manifest` does not list, or a directory that holds none that it lists. A check of
///   the staged files reads them by the directory, so such an entry would change what it checks
///   with no change to the MAC.
///
/// Each refusal names the path inside the archive, never where a link points.
pub(super) fn unpacked_entries(
    staging: &Path,
    manifest: &Manifest,
    (mac, left_out): (bool, &super::names::LeftOut),
) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let refused = |name: &Path, why: &str| {
        StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} {why}, so this archive is not one to unpack",
                name.display()
            )),
        )
    };
    let unread = |name: &Path, error: rustix::io::Errno| {
        StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} could not be read in the staging directory: {}",
                name.display(),
                std::io::Error::from(error)
            )),
        )
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let kind_of = |directory: &OwnedFd, name: &std::ffi::CStr, shown: &Path| {
        rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
            .map_err(|error| unread(shown, error))
    };

    // The top of the staging directory.
    let top = rustix::fs::openat(rustix::fs::CWD, staging, flags, Mode::empty())
        .map_err(|error| unread(Path::new("."), error))?;
    let mut state = None;
    for entry in rustix::fs::Dir::read_from(&top).map_err(|error| unread(Path::new("."), error))? {
        let entry = entry.map_err(|error| unread(Path::new("."), error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let shown = PathBuf::from(String::from_utf8_lossy(bytes).into_owned());
        let kind = kind_of(&top, entry.file_name(), &shown)?;
        match (bytes, kind) {
            (b"manifest.json", FileType::RegularFile) => {}
            (b"manifest.mac", FileType::RegularFile) if mac => {}
            (b"state", FileType::Directory) => {
                state = Some(
                    rustix::fs::openat(&top, entry.file_name(), flags, Mode::empty())
                        .map_err(|error| unread(&shown, error))?,
                );
            }
            (b"state", _) => return Err(refused(&shown, "is no directory, or is a link")),
            _ => {
                return Err(refused(
                    &shown,
                    "is beside the state root in the archive, where a backup writes nothing but \
                     its manifest",
                ));
            }
        }
    }
    let Some(state) = state else {
        return Ok(());
    };
    // The entries of a revision that the restore leaves out are not written, so one in the stage is
    // one that no listed entry put there.
    let listed: std::collections::BTreeSet<&Path> = manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .filter(|path| {
            super::names::revision_of(path).is_none_or(|revision| !left_out.contains(&revision))
        })
        .collect();
    let holding: std::collections::BTreeSet<&Path> = listed
        .iter()
        .flat_map(|path| path.ancestors().skip(1))
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    // The first entry that the manifest does not list, refused after the walk, so a refusal of
    // its own above, such as a side file in an unlisted directory, keeps its words.
    let mut unlisted = None;

    let mut directories = vec![(state, PathBuf::new())];
    while let Some((directory, relative)) = directories.pop() {
        let shown_directory = Path::new("state").join(&relative);
        let listing = rustix::fs::Dir::read_from(&directory)
            .map_err(|error| unread(&shown_directory, error))?;
        for entry in listing {
            let entry = entry.map_err(|error| unread(&shown_directory, error))?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let text = String::from_utf8_lossy(bytes).into_owned();
            let inside = relative.join(&text);
            let kind = kind_of(&directory, entry.file_name(), &inside)?;
            if relative.as_os_str().is_empty()
                && let Some(why) =
                    reserved(&text.to_ascii_lowercase()).or(query_log::old_log_kind(&text, kind))
            {
                return Err(refused(&inside, why));
            }
            if database_place(&inside) {
                if !bytes.is_ascii() {
                    return Err(refused(&inside, OUTSIDE_ASCII_REFUSAL));
                }
                if side_file(&text) {
                    return Err(refused(&inside, SIDE_FILE_REFUSAL));
                }
            }
            // Before the entries that no manifest lists: the words of the keys say more.
            let above = kind == FileType::Directory && holding.contains(inside.as_path());
            let of_a_key = above || key_files::zone_of(&inside).is_some();
            if kind != FileType::Symlink && keys::holds(&inside) && !of_a_key {
                return Err(refused(&inside, keys::REFUSAL));
            }
            match kind {
                // No backup writes a link, and a link under any spelling can stand for a directory
                // or a file that the manifest names, on a volume that ignores case too.
                FileType::Symlink => {
                    return Err(refused(&inside, "is a link, which no backup writes"));
                }
                FileType::Directory => {
                    if !holding.contains(inside.as_path()) {
                        unlisted.get_or_insert_with(|| inside.clone());
                    }
                    let opened =
                        rustix::fs::openat(&directory, entry.file_name(), flags, Mode::empty())
                            .map_err(|error| unread(&inside, error))?;
                    directories.push((opened, inside));
                }
                FileType::RegularFile if listed.contains(inside.as_path()) => {}
                _ => {
                    unlisted.get_or_insert(inside);
                }
            }
        }
    }
    match unlisted {
        Some(inside) => Err(refused(&inside, UNLISTED_REFUSAL)),
        None => Ok(()),
    }
}
