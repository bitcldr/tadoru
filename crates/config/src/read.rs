//! The bounded read of one regular file, opened without following a link at the last step.

use crate::ConfigError;

/// One file, opened without following a link at the last step.
///
/// `O_NOFOLLOW` refuses a link at the name itself, and not one at a directory above it. The walk of
/// the config root holds each directory instead (`collect_into` of the command applier). The
/// readers that still come here by a path move onto that walk one by one.
#[cfg(unix)]
pub(crate) fn open_without_following(path: &std::path::Path) -> Result<std::fs::File, ConfigError> {
    use rustix::fs::{Mode, OFlags};

    // `O_NONBLOCK` as well, because the kind is read from the descriptor and an open has to
    // happen first. A regular file that became a pipe between the entry and this call would
    // otherwise wait here for a writer, holding the one lock there is, and the check below would
    // never run. The flag does nothing to a regular file. Found by review.
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|error| ConfigError::unreadable(path, &std::io::Error::from(error)))
}

/// Where the flag does not exist. Nothing ships on such a platform, and a development build
/// there reads the file the ordinary way.
#[cfg(not(unix))]
pub(crate) fn open_without_following(path: &std::path::Path) -> Result<std::fs::File, ConfigError> {
    std::fs::File::open(path).map_err(|error| ConfigError::unreadable(path, &error))
}

/// One regular file, opened without following a link and refused past `limit`.
///
/// For a reader that looked at the path first, for a clear message about a link. The look and the
/// open are two looks at a name that can change between them, so the kind is read again from the
/// descriptor. Review found the reader of a zone directory opening by path after its look.
pub(crate) fn read_regular(path: &std::path::Path, limit: u64) -> Result<Vec<u8>, ConfigError> {
    let opened = open_without_following(path)?;
    let held = opened
        .metadata()
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    if !held.is_file() {
        return Err(ConfigError::invalid(
            path,
            "configuration",
            "is not a regular file",
        ));
    }
    read_open(opened, path, limit)
}

/// One file, from a descriptor somebody already opened, refused past `limit` rather than read past
/// it.
///
/// One byte more than the limit is read, so a file exactly at the limit is accepted and one
/// over it is refused with the difference known.
pub(crate) fn read_open(
    file: std::fs::File,
    path: &std::path::Path,
    limit: u64,
) -> Result<Vec<u8>, ConfigError> {
    use std::io::Read as _;

    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    if contents.len() as u64 > limit {
        return Err(ConfigError::invalid(
            path,
            "configuration",
            format!("is larger than {limit} bytes, the most that a file of its kind holds"),
        ));
    }
    Ok(contents)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
