//! Two passwords tried on one read of a PKCS #12 file, for a restore that must tell whether the
//! password that it replaces is the only one that opens the file that the next start reads. The
//! file is opened, judged and read once, as a start reads it, and each password opens the same
//! bytes. The key is not judged: the start judges it and names its own fault.

use std::path::Path;

use super::{Refusal, pkcs12_read};
use crate::secrets::Held;
use tadoru_core::Secret;

/// What one password did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tried {
    /// The MAC and the safes opened, and the reader found the key and the chain.
    Accepted,
    /// The password does not open the file: its MAC, or a safe or a key under it.
    Refused,
    /// The file does not open for a cause other than the password.
    Malformed,
    /// The password does not read, so it was not tried.
    NotTried,
}

/// Why the file did not read, as the start would refuse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFault {
    NotAFile,
    Owner,
    Mode,
    TooLarge,
    Unread,
}

/// What the read of the file gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRead {
    /// No file is at the path.
    Absent,
    Unread(FileFault),
    /// The file read, and each password, in order, gave this.
    Read {
        tries: [Tried; 2],
    },
}

/// Read the PKCS #12 file at `path` once, as a start reads it, and try each of `passwords` on the
/// same bytes. An unset password is tried as the empty one, as a start tries it. With `placed`,
/// the owner and the mode judged are those that a restore gives a file that it places, the user
/// that runs it and that mode. The bytes stay in the wiped buffer of the reader.
pub fn pkcs12_tried(path: &Path, placed: Option<u32>, passwords: [&Held; 2]) -> FileRead {
    let buffer = match pkcs12_read(path, placed, &mut None) {
        Ok(buffer) => buffer,
        Err(Refusal::Unopened { error, .. }) if error.kind() == std::io::ErrorKind::NotFound => {
            return FileRead::Absent;
        }
        Err(refusal) => return FileRead::Unread(fault(&refusal)),
    };
    let Some(bytes) = buffer.content() else {
        return FileRead::Unread(FileFault::TooLarge);
    };
    FileRead::Read {
        tries: passwords.map(|held| tried(bytes, held)),
    }
}

fn tried(bytes: &[u8], held: &Held) -> Tried {
    let empty;
    let secret = match held {
        Held::Set { value, .. } => value,
        Held::Unset => {
            empty = Secret::new(String::new());
            &empty
        }
        Held::Unreadable(_) => return Tried::NotTried,
    };
    let password = cert_files::Password::new(secret.expose());
    match cert_files::pkcs12::open(bytes, &password) {
        Ok(_) => Tried::Accepted,
        Err(unopened) => {
            let refusal = Refusal::Pkcs12Unopened {
                path: std::path::PathBuf::new(),
                unopened,
            };
            match refusal.by_password() {
                true => Tried::Refused,
                false => Tried::Malformed,
            }
        }
    }
}

fn fault(refusal: &Refusal) -> FileFault {
    match refusal {
        Refusal::NotAFile { .. } => FileFault::NotAFile,
        Refusal::Owner { .. } => FileFault::Owner,
        Refusal::Mode { .. } => FileFault::Mode,
        Refusal::Pkcs12TooLarge { .. } | Refusal::TooLarge { .. } => FileFault::TooLarge,
        _ => FileFault::Unread,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "tried_tests.rs"]
mod tests;
