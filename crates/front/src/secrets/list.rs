//! What the list of all secrets says of each kind that no account holds.
//!
//! The two passwords and the client secret come from the book of a running server, or from a read
//! of their files with the server stopped. For each other kind the look goes over the entries of
//! the files and opens no file of a key, so no byte of one is ever in the memory of the server for
//! a list. It reads the entries that name the certificate in force, which hold no secret.
//!
//! Each kind has the rules of the code that reads its files: the files of TSIG, of the signed
//! zones, of the certificates that the server made and the setup token are of the user of the
//! server, with mode 0600, in directories of mode 0700. A key file of a zone has one name. The ACME
//! store checks no owner and no mode, so the look does not either. A kind with several keys in
//! force has one row: the newest time, or the first fault in the order of the names.
//!
//! The look takes no lock and changes nothing. A file that goes while it looks counts as not there.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use api::secrets::{Listed, ListedFault, ListedSecret, ListedState};
use config::command::KeyFileFault;
use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno;
use tadoru_core::{SecretFault, ServerSecret, UnixSeconds};

use super::files::{Cause, Failed, READ_FLAGS, Step, is_link, judge, judge_kept, service};
use super::{Book, Files, Held};
use crate::self_signed::Pointer;

/// How long one look goes on at most. It asks between two steps, so a step of a disk that hangs
/// outlasts it.
pub const BOUND: Duration = Duration::from_secs(4);
/// How many names one look reads from directories at most.
const MOST_NAMES: usize = KeyFileFault::MOST_NAMES;
/// The entry that names the certificate in force of a store.
const POINTER: &str = "current";
/// The longest such entry that a look reads.
const POINTER_BOUND: u64 = 256;
const KEY: &str = "key.pem";
/// The new key of an ACME account, while the authority may hold either.
const NEXT_KEY: &str = "key.next.pem";

/// The three kinds that the book holds, in the order of the list.
const OF_THE_BOOK: usize = 3;

/// The list of a running server: the book of now, and `keys`, from [`keys`] or [`unfinished`].
pub(super) fn of_book(book: &Book, keys: Vec<Listed>) -> Vec<Listed> {
    held(|secret| state_of(&book.entry(secret).held), keys)
}

/// The list with the server stopped, by a caller that holds the state root. It reads the three
/// files as a start does, wipes each value, and removes nothing.
pub fn stopped(files: &Files) -> Vec<Listed> {
    let keys = keys(files, Instant::now() + BOUND);
    held(|secret| state_of(&files.read(secret)), keys)
}

fn held(state: impl Fn(ServerSecret) -> ListedState, keys: Vec<Listed>) -> Vec<Listed> {
    ListedSecret::ALL
        .into_iter()
        .zip(ServerSecret::all())
        .map(|(secret, name)| Listed {
            secret,
            state: state(name),
        })
        .chain(keys)
        .collect()
}

fn state_of(held: &Held) -> ListedState {
    match held {
        Held::Unset => ListedState::Unset,
        Held::Set { changed_at, .. } => ListedState::Set {
            changed_at: changed_at.and_then(seconds),
        },
        Held::Unreadable(fault) => ListedState::Unreadable(ListedFault::File(*fault)),
    }
}

/// The time of a file in Unix seconds, or `None` before 1970.
pub(super) fn seconds(time: SystemTime) -> Option<UnixSeconds> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(since.as_secs()).ok().map(UnixSeconds::new)
}

/// The kinds that a look at the files answers, in the order of the list.
fn of_the_files() -> impl Iterator<Item = ListedSecret> {
    ListedSecret::ALL.into_iter().skip(OF_THE_BOOK)
}

/// The rows of a look that gave no answer in time.
pub(super) fn unfinished() -> Vec<Listed> {
    let state = ListedState::Unreadable(ListedFault::Unfinished);
    let rows = of_the_files().map(|secret| Listed { secret, state });
    rows.collect()
}

/// Look at the files of each kind that the book does not hold, until `until`. It blocks.
pub(super) fn keys(files: &Files, until: Instant) -> Vec<Listed> {
    let mut look = Look {
        files,
        until,
        names: MOST_NAMES,
    };
    let rows = of_the_files().map(|secret| Listed {
        secret,
        state: match look.at(secret) {
            Ok(None) => ListedState::Unset,
            Ok(Some(changed_at)) => ListedState::Set { changed_at },
            Err(fault) => ListedState::Unreadable(fault),
        },
    });
    rows.collect()
}

/// The time of the newest file of a kind, or `None` where the kind has none.
type Seen = Result<Option<Option<UnixSeconds>>, ListedFault>;

/// Which entries the code that reads a kind takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Of the user of the server, with the modes 0700 and 0600.
    Kept,
    /// The same, and a file has one name.
    OneName,
    /// Of any owner and mode, with no link followed.
    Any,
}

struct Look<'a> {
    files: &'a Files,
    until: Instant,
    /// How many names this look can still read.
    names: usize,
}

impl Look<'_> {
    fn at(&mut self, secret: ListedSecret) -> Seen {
        match secret {
            // The book has them.
            ListedSecret::TlsPkcs12Password
            | ListedSecret::OutboundProxyPassword
            | ListedSecret::OidcClientSecret => Ok(None),
            ListedSecret::TsigKeys => {
                let directory = self.directory(&["secrets", "tsig"], Rule::Kept)?;
                self.file_in(directory.as_ref(), "keys.toml", Rule::Kept)
            }
            ListedSecret::AcmeAccountKey => self.accounts(),
            ListedSecret::AcmeCertificateKey => {
                self.in_force(&["pki", "acme"], &["certificates"], Rule::Any, |text| {
                    let serial = std::str::from_utf8(text).ok()?.trim_end_matches('\n');
                    let digits = |byte: u8| byte.is_ascii_hexdigit() || byte == b'-';
                    (!serial.is_empty() && serial.bytes().all(digits)).then(|| serial.to_owned())
                })
            }
            ListedSecret::SelfSignedKey => self.made_here("self-signed"),
            ListedSecret::TransferIdentityKey => self.made_here("transfer-client"),
            ListedSecret::ZoneSigningKeys => self.zones(),
            ListedSecret::SetupToken => {
                let root = self.directory(&[], Rule::Any)?;
                self.file_in(root.as_ref(), api::setup::FILE, Rule::Kept)
            }
        }
    }

    /// The key of each ACME account, and the new one of a change that did not end. Each directory
    /// of an account must hold its key.
    fn accounts(&mut self) -> Seen {
        let Some(accounts) = self.directory(&["pki", "acme", "accounts"], Rule::Any)? else {
            return Ok(None);
        };
        self.each(&accounts, Rule::Any, |look, account| {
            let key = look.file(account, KEY, Rule::Any)?;
            let key = key.ok_or(ListedFault::Missing)?;
            Ok(Some(match look.file(account, NEXT_KEY, Rule::Any)? {
                Some(next) => key.max(next),
                None => key,
            }))
        })
    }

    /// The key file of each zone. A directory with none is of a zone that is not signed any more.
    fn zones(&mut self) -> Seen {
        let Some(zones) = self.directory(&["secrets", "dnssec"], Rule::Kept)? else {
            return Ok(None);
        };
        self.each(&zones, Rule::Kept, |look, zone| {
            look.file(zone, "keys.toml", Rule::OneName)
        })
    }

    /// The key in force of a store of certificates that the server signed for itself.
    fn made_here(&mut self, store: &str) -> Seen {
        self.in_force(&["pki", store], &[], Rule::Kept, |text| {
            let pointer = Pointer::read(text).ok()?;
            Some(pointer.serving.as_str().to_owned())
        })
    }

    /// The key that the entry `current` of `store` names, in a directory of its own name below
    /// `below`. An older key that no such entry names is not in force. `parse` gives that name, and
    /// `None` for a text that names none, as a change that did not settle leaves it.
    fn in_force(
        &mut self,
        store: &[&str],
        below: &[&str],
        rule: Rule,
        parse: impl Fn(&[u8]) -> Option<String>,
    ) -> Seen {
        let Some(mut directory) = self.directory(store, rule)? else {
            return Ok(None);
        };
        let Some(text) = self.pointer(&directory, rule)? else {
            return Ok(None);
        };
        let name = parse(&text).ok_or(ListedFault::File(SecretFault::Unsettled))?;
        for step in below.iter().copied().chain([name.as_str()]) {
            let next = self.step(&directory, step, rule)?;
            directory = next.ok_or(ListedFault::Missing)?;
        }
        match self.file(&directory, KEY, rule)? {
            Some(time) => Ok(Some(time)),
            None => Err(ListedFault::Missing),
        }
    }

    /// `look` in each directory below `above`, in the order of the names: the newest time, or the
    /// first fault. An entry that is no directory is no key of this kind, and a name with a dot in
    /// front is of a write that did not end.
    fn each(
        &mut self,
        above: &OwnedFd,
        rule: Rule,
        look: impl Fn(&mut Self, &OwnedFd) -> Seen,
    ) -> Seen {
        let mut newest = None;
        for name in self.names_in(above)? {
            let below = match self.step(above, &name, rule) {
                Ok(Some(below)) => below,
                Ok(None) | Err(ListedFault::File(SecretFault::DirectoryNotADirectory)) => continue,
                Err(fault) => return Err(fault),
            };
            newest = newest.max(look(self, &below)?);
        }
        Ok(newest)
    }

    fn names_in(&mut self, directory: &OwnedFd) -> Result<Vec<String>, ListedFault> {
        self.reach(Step::ListKeys)
            .map_err(|_| ListedFault::File(SecretFault::DirectoryUnread))?;
        let failed = |_| ListedFault::File(SecretFault::DirectoryUnread);
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(directory).map_err(failed)? {
            self.in_time()?;
            self.names = self.names.checked_sub(1).ok_or(ListedFault::Unfinished)?;
            // The server makes each name of a key directory of ASCII.
            if let Ok(name) = entry.map_err(failed)?.file_name().to_str()
                && !name.starts_with('.')
            {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// The directory at `path` below the state root, or `None` where a part of it is missing.
    fn directory(&self, path: &[&str], rule: Rule) -> Result<Option<OwnedFd>, ListedFault> {
        self.in_time()?;
        let mut directory = self.files.open_root().map_err(directory_fault)?;
        for name in path {
            match self.step(&directory, name, rule)? {
                Some(below) => directory = below,
                None => return Ok(None),
            }
        }
        Ok(Some(directory))
    }

    fn step(
        &self,
        above: &OwnedFd,
        name: &str,
        rule: Rule,
    ) -> Result<Option<OwnedFd>, ListedFault> {
        self.in_time()?;
        let opened = self.files.open_directory(above, name, false);
        let Some((directory, found)) = opened.map_err(directory_fault)? else {
            return Ok(None);
        };
        if rule != Rule::Any {
            judge(&found).map_err(directory_fault)?;
        }
        Ok(Some(directory))
    }

    fn file_in(&self, directory: Option<&OwnedFd>, name: &str, rule: Rule) -> Seen {
        directory.map_or(Ok(None), |directory| self.file(directory, name, rule))
    }

    /// The entry of the file `name`, with no open and no link followed.
    fn file(&self, directory: &OwnedFd, name: &str, rule: Rule) -> Seen {
        self.in_time()?;
        self.reach(Step::LookKeys)
            .map_err(|_| ListedFault::File(SecretFault::Unread))?;
        let found = match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => found,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(ListedFault::File(SecretFault::Unread)),
        };
        let regular = match FileType::from_raw_mode(found.st_mode) {
            FileType::Symlink => return Err(ListedFault::File(SecretFault::Link)),
            kind => kind == FileType::RegularFile,
        };
        // The mode is a `u16` on macOS and a `u32` on Linux.
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(found.st_mode);
        let judged = match rule {
            Rule::Any if !regular => Err(SecretFault::NotAFile),
            Rule::Any => Ok(()),
            Rule::Kept | Rule::OneName => judge_kept(regular, found.st_uid, mode, service()),
        };
        judged.map_err(ListedFault::File)?;
        if rule == Rule::OneName && found.st_nlink > 1 {
            return Err(ListedFault::File(SecretFault::HardLink));
        }
        if found.st_size == 0 {
            return Err(ListedFault::File(SecretFault::Empty));
        }
        // Its type is narrower on some systems.
        #[allow(clippy::useless_conversion)]
        let time = i64::from(found.st_mtime);
        Ok(Some(Some(UnixSeconds::new(time))))
    }

    /// The text of the entry that names the certificate in force. It is no secret, and the one file
    /// that a look opens.
    fn pointer(&self, store: &OwnedFd, rule: Rule) -> Result<Option<Vec<u8>>, ListedFault> {
        let Some(_) = self.file(store, POINTER, rule)? else {
            return Ok(None);
        };
        self.reach(Step::Read)
            .map_err(|_| ListedFault::File(SecretFault::Unread))?;
        let opened = rustix::fs::openat(store, POINTER, READ_FLAGS, Mode::empty());
        let file = match opened {
            Ok(opened) => std::fs::File::from(opened),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) if is_link(store, POINTER) => {
                return Err(ListedFault::File(SecretFault::Link));
            }
            Err(_) => return Err(ListedFault::File(SecretFault::Unread)),
        };
        let mut text = Vec::new();
        file.take(POINTER_BOUND)
            .read_to_end(&mut text)
            .map_err(|_| ListedFault::File(SecretFault::Unread))?;
        Ok(Some(text))
    }

    /// A point where a test holds or fails the look, or counts what it opened.
    fn reach(&self, step: Step) -> Result<(), Failed> {
        self.files.before(step)
    }

    fn in_time(&self) -> Result<(), ListedFault> {
        match Instant::now() < self.until {
            true => Ok(()),
            false => Err(ListedFault::Unfinished),
        }
    }
}

fn directory_fault(failed: Failed) -> ListedFault {
    ListedFault::File(match failed.cause {
        Cause::Judged(fault) => fault,
        Cause::System(_) => SecretFault::DirectoryUnread,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
