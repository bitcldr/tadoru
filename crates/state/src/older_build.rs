//! The files that an older build kept in the state root, each store in a file of its own. This
//! build keeps all four as parts of `state.sqlite` and never opens them. These are the only
//! places that spell their names: a message, a test fixture or a check of the state root takes the
//! name from here, so a stale word in a message or a comment of another file is a failure of the
//! guard test `tests/older_names.rs`.
//!
//! The names of the entries of an archive under `parts/` are another thing: this build still
//! writes and reads them, and their constants stay where each part copies itself.

/// The accounts, the tokens and the sessions of an older build.
pub const AUTH: &str = "auth.sqlite";

/// The ledger of an older build.
pub const CONTROL: &str = "control.sqlite";

/// The serial witness of an older build.
pub const SERIALS: &str = "serials.sqlite";

/// The time each record last changed, of an older build.
pub const RECORD_TIMES: &str = "record_times.sqlite";

/// The four, in the order of the parts of the state file that replaced them.
pub const FILES: [&str; 4] = [AUTH, CONTROL, SERIALS, RECORD_TIMES];

/// The first name of [`FILES`] that stands in the state root `root`, where it holds no state file
/// and no marker of a publication that reads: a root of the layout of a build before the state
/// file, also where its `owner.sqlite` was deleted. Only a regular file at the name of the state
/// file, or a marker that reads, proves the layout of this build, since a publication of this build
/// named the state file. Each look goes below the root that `root` holds, whatever its path names
/// since. A marker beside a state file is not judged here: the finish of a publication reads it.
/// `None` for a root of this layout.
///
/// # Errors
///
/// A look at a name that fails for another cause than its absence, and a marker that does not read.
pub fn layout_left(
    root: &crate::backup::PinnedRoot,
) -> Result<Option<&'static str>, crate::error::StoreError> {
    use rustix::fs::{AtFlags, FileType};
    let looked = |name: &str| -> Result<Option<FileType>, crate::error::StoreError> {
        match rustix::fs::statat(root.descriptor(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => Ok(Some(FileType::from_raw_mode(found.st_mode))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(crate::error::StoreError::failed(
                "reading the state root",
                &std::io::Error::from(error),
            )),
        }
    };
    if looked(sqlite_base::part::FILE)? == Some(FileType::RegularFile) {
        return Ok(None);
    }
    let marker = crate::publish::pending_in(root.descriptor(), root.path()).map_err(|error| {
        crate::error::StoreError::failed("reading the marker of a publication", &error)
    })?;
    if marker.is_some() {
        return Ok(None);
    }
    for name in FILES {
        if looked(name)?.is_some() {
            return Ok(Some(name));
        }
    }
    Ok(None)
}
