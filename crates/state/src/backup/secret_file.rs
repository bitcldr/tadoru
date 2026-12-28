//! The read of a secret file for a backup, below the state root that the backup holds, and the
//! bounds and the rule of the value of a shared secret in a backup and in an archive.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::{CLIENT_SECRET_FILE_MAX, Secret, SharedSecret, split_client_secret_file};
use zeroize::Zeroizing;

use super::{Entry, Message, failed_at, key_files, server_secrets};
use crate::error::StoreError;

/// The longest file of a shared secret, in bytes. The one shared secret is the client secret, whose
/// file holds its provider beside the value.
const LARGEST: usize = CLIENT_SECRET_FILE_MAX;

const READING: &str = "reading a secret to encrypt it";

/// Open the directory `relative` of the state root `root`, one component at a time, with no link
/// followed. `None` where a component is missing.
pub(super) fn directory(root: &OwnedFd, relative: &Path) -> Result<Option<OwnedFd>, Errno> {
    let mut opened = None;
    for component in relative.components() {
        let above = opened.as_ref().unwrap_or(root);
        match key_files::opened(above, Path::new(component.as_os_str()))? {
            Some(next) => opened = Some(next),
            None => return Ok(None),
        }
    }
    Ok(opened)
}

/// The bytes of the file `relative` of the state root `root`, which `at` names in a refusal. Each
/// component is opened with no link followed, and the checks are of the file that is read, so an
/// entry that took a name after the walk gives no byte of a file outside the root. A shared secret
/// has one name, and a value that the server takes.
///
/// # Errors
///
/// A file that does not read, or that fails a check. No text holds a byte of the file.
pub(super) fn read(
    root: &OwnedFd,
    relative: &Path,
    at: &Path,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let refused =
        |why: &str| StoreError::failed(READING, &Message(format!("{} {why}", at.display())));
    let failed = |error: Errno| match error {
        Errno::LOOP | Errno::NOTDIR => refused(
            "is a link, or a directory above it is a link or no directory, and a backup follows no \
             link",
        ),
        error => failed_at(READING, at, error),
    };
    let above = relative.parent().unwrap_or(Path::new(""));
    let above = directory(root, above)
        .and_then(|found| found.ok_or(Errno::NOENT))
        .map_err(failed)?;
    // With no wait at a pipe.
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let name = relative.file_name().unwrap_or_default();
    let file = rustix::fs::openat(&above, name, flags, Mode::empty()).map_err(failed)?;
    let file = File::from(file);
    let unread = |error: std::io::Error| refused(&format!("does not read: {error}"));
    let found = file.metadata().map_err(unread)?;
    if !found.is_file() {
        return Err(refused("is no regular file"));
    }
    if server_secrets::shared(relative) && found.nlink() > 1 {
        return Err(refused(
            "has a second name, a hard link, so the file can be of another program. Write the \
             secret again, or remove the file, and run the backup again",
        ));
    }
    let secret = of_shared(relative);
    if secret.is_some() && found.len() > LARGEST as u64 {
        return Err(refused(TOO_LONG_HERE));
    }
    let plain = match secret {
        Some(_) => bounded(file),
        // The whole room at once, because a buffer that grows leaves its bytes behind.
        None => usize::try_from(found.len())
            .map_err(std::io::Error::other)
            .and_then(|length| {
                let mut plain = Zeroizing::new(Vec::with_capacity(length + 1));
                { file }.read_to_end(&mut plain).map(|_| plain)
            }),
    }
    .map_err(unread)?;
    if let Some(Err(why)) = secret.map(|secret| value_checked(secret, &plain)) {
        return Err(refused(&format!(
            "is no secret that the server takes: {why}. Write the secret again, or remove the \
             file, and run the backup again"
        )));
    }
    Ok(plain)
}

/// The bytes of `file`, and no more than one past the longest value. The buffer has one length from
/// its start and is wiped at its drop, so a file that grows since its length was read leaves no copy.
fn bounded(mut file: impl std::io::Read) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut plain = Zeroizing::new(vec![0; LARGEST + 1]);
    let mut length = 0;
    while length < plain.len() {
        match file.read(&mut plain[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    plain.truncate(length);
    Ok(plain)
}

const TOO_LONG_HERE: &str = "is no secret that the server takes: the file is longer than the one \
     of a secret can be. Write the secret again, or remove the file, and run the backup again";

/// The shared secret whose file `relative` is. It copies no part of the path.
fn of_shared(relative: &Path) -> Option<SharedSecret> {
    if !server_secrets::shared(relative) || relative.components().count() != 3 {
        return None;
    }
    SharedSecret::from_name(relative.file_name()?.to_str()?)
}

/// Why `plain` cannot be the value of `secret`, with no byte of it.
fn value_checked(secret: SharedSecret, plain: &[u8]) -> Result<(), String> {
    // The length before the copy, and a copy that wipes itself.
    if plain.len() > LARGEST {
        return Err(tadoru_core::BadValue::TooLong.to_string());
    }
    let value = match secret {
        SharedSecret::OidcClientSecret => match split_client_secret_file(plain) {
            Some((value, _)) => value,
            None => return Err("its file holds more or less than a value and its provider".into()),
        },
    };
    let Some(value) = Secret::from_utf8(Zeroizing::new(value.to_vec())) else {
        return Err(tadoru_core::BadValue::NotPrintable.to_string());
    };
    secret.check(&value).map_err(|why| why.to_string())
}

/// Refuse the opened value `plain` of the entry `relative` of an archive, where it is a shared
/// secret that a start does not read. It runs while the archive is staged, before a restore changes
/// anything.
pub(super) fn opened_value_checked(relative: &Path, plain: &[u8]) -> Result<(), StoreError> {
    match of_shared(relative).map(|secret| value_checked(secret, plain)) {
        Some(Err(why)) => Err(StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} in the archive is no secret that the server takes: {why}",
                relative.display()
            )),
        )),
        Some(Ok(())) | None => Ok(()),
    }
}

/// Why an archive whose sealed shared secret is longer than one can be is refused, after its name.
pub(super) const TOO_LONG: &str = "is longer than a sealed shared secret can be";

/// Whether `entry` is a shared secret that is longer than one can be, by its length in the archive.
/// The manifest is asked, so nothing of the entry is unpacked or opened.
pub(super) fn too_long(entry: &Entry) -> bool {
    of_shared(&entry.path).is_some() && entry.bytes > LARGEST as u64 + key_files::SEAL_OCTETS
}
